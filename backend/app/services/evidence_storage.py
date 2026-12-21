"""Private object storage abstraction for forensic evidence and PDF reports."""

import hashlib
import hmac
import re
import secrets
import time
from pathlib import Path
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status

from app.core.config import Settings
from app.services.supabase_storage import create_short_lived_signed_url

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_EPHEMERAL_FALLBACK_KEY = secrets.token_bytes(32)


def _signing_secret(settings: Settings) -> bytes:
    configured = (
        settings.SUPABASE_JWT_SECRET or settings.effective_supabase_secret_key
    )
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_FALLBACK_KEY


def _local_vault_root(settings: Settings) -> Path:
    root = Path(settings.EVIDENCE_LOCAL_VAULT_DIR).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _is_remote_supabase_configured(settings: Settings) -> bool:
    """Only treat Supabase Storage as live remote if URL is non-test & secret key exists."""
    url = (settings.SUPABASE_URL or "").strip()
    secret = (settings.effective_supabase_secret_key or "").strip()
    if not url or not secret:
        return False
    if "unit-test.supabase.co" in url or "example.supabase.co" in url:
        return False
    return True


def sanitize_original_filename(raw_name: str | None) -> str:
    """Strip any directory components or dangerous characters from client filename."""
    if not raw_name or not raw_name.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a valid filename.",
        )
    if "\x00" in raw_name or ".." in raw_name or "/" in raw_name or "\\" in raw_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal or separator characters are rejected.",
        )
    base = Path(raw_name.strip()).name
    if not base or base.startswith(".") and base.count(".") == 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded filename is invalid.",
        )
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned[:200]


def generate_randomized_storage_path(
    *,
    organization_id: UUID,
    scope_folder: str,
    scope_id: UUID,
    extension: str,
) -> str:
    """Create a randomized tenant-isolated storage key avoiding predictable paths."""
    ext = extension.lower() if extension and _SAFE_SEGMENT_RE.match(extension.lstrip(".")) else ""
    if ext and not ext.startswith("."):
        ext = f".{ext}"
    random_name = f"{uuid4().hex}{ext}"
    return f"{organization_id}/{scope_folder}/{scope_id}/{random_name}"


def _resolve_local_object_path(settings: Settings, bucket: str, scoped_path: str) -> Path:
    root = (_local_vault_root(settings) / bucket).resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidate = (root / scoped_path).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Blocked unsafe storage path resolution.",
        ) from exc
    return candidate


def upload_private_bytes(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
    data: bytes,
    content_type: str,
) -> str:
    """Store binary bytes in private Supabase Storage or private local vault."""
    if _is_remote_supabase_configured(settings):
        base_url = settings.SUPABASE_URL.rstrip("/")  # type: ignore[union-attr]
        secret = settings.effective_supabase_secret_key  # type: ignore[assignment]
        endpoint = f"{base_url}/storage/v1/object/{bucket}/{scoped_path}"
        headers = {
            "apikey": str(secret),
            "Authorization": f"Bearer {secret}",
            "Content-Type": content_type,
            "x-upsert": "false",
        }
        try:
            with httpx.Client(timeout=15.0) as client:
                response = client.post(endpoint, headers=headers, content=data)
            if response.status_code < 400:
                return f"supabase://{bucket}/{scoped_path}"
        except httpx.HTTPError:
            # In offline/airgapped lab environments, fail closed unless local vault is allowed
            if settings.ENVIRONMENT == "production":
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Unable to store artifact in Supabase Storage.",
                )

    dest = _resolve_local_object_path(settings, bucket, scoped_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return f"private-vault://{bucket}/{scoped_path}"


def read_private_bytes(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
) -> bytes:
    """Retrieve stored binary bytes for SHA-256 verification or authorized download."""
    local_file = _resolve_local_object_path(settings, bucket, scoped_path)
    if local_file.is_file():
        return local_file.read_bytes()

    if _is_remote_supabase_configured(settings):
        base_url = settings.SUPABASE_URL.rstrip("/")  # type: ignore[union-attr]
        secret = settings.effective_supabase_secret_key  # type: ignore[assignment]
        endpoint = f"{base_url}/storage/v1/object/authenticated/{bucket}/{scoped_path}"
        headers = {
            "apikey": str(secret),
            "Authorization": f"Bearer {secret}",
        }
        try:
            with httpx.Client(timeout=15.0) as client:
                response = client.get(endpoint, headers=headers)
            if response.status_code < 400:
                return response.content
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Unable to retrieve private evidence object from Supabase Storage.",
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Stored evidence object not found in private vault.",
    )


def create_expiring_download_token(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
    expires_in_seconds: int,
) -> str:
    """Create a short-lived HMAC-signed token for local vault download fallback."""
    secret = _signing_secret(settings)
    exp = int(time.time()) + expires_in_seconds
    msg = f"{bucket}:{scoped_path}:{exp}".encode("utf-8")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_expiring_download_token(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
    token: str,
) -> bool:
    """Validate short-lived HMAC token without timing side-channels."""
    try:
        exp_str, sig = token.split(".", 1)
        exp = int(exp_str)
    except (ValueError, AttributeError):
        return False
    if exp < int(time.time()):
        return False
    secret = _signing_secret(settings)
    msg = f"{bucket}:{scoped_path}:{exp}".encode("utf-8")
    expected_sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected_sig)


def issue_evidence_download_url(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
    evidence_or_report_id: UUID,
    resource_kind: str = "evidence",
) -> str:
    """Generate a short-lived signed download URL (Supabase or local signed route)."""
    local_file = _resolve_local_object_path(settings, bucket, scoped_path)
    if not local_file.is_file() and _is_remote_supabase_configured(settings):
        return create_short_lived_signed_url(
            settings=settings,
            bucket=bucket,
            scoped_path=scoped_path,
            action="download",
        )

    token = create_expiring_download_token(
        settings=settings,
        bucket=bucket,
        scoped_path=scoped_path,
        expires_in_seconds=settings.SIGNED_URL_TTL_SECONDS,
    )
    prefix = (
        f"/api/v1/evidence/{evidence_or_report_id}/download"
        if resource_kind == "evidence"
        else f"/api/v1/forensics/reports/{evidence_or_report_id}/download"
    )
    return f"{prefix}?token={token}"

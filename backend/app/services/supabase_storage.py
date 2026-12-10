"""Server-side Supabase Storage signed URL service for private buckets."""

import re
from uuid import UUID

import httpx
from fastapi import HTTPException, status

from app.core.config import Settings

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def build_org_scoped_path(organization_id: UUID, raw_path: str) -> str:
    """Sanitize object path and force <organization_id>/... tenant prefix."""
    cleaned = raw_path.strip().lstrip("/")
    if not cleaned or ".." in cleaned or "\\" in cleaned:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage object path.",
        )

    parts = [part for part in cleaned.split("/") if part]
    if not parts or any(not _SAFE_SEGMENT_RE.match(part) for part in parts):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Storage path contains unsupported characters.",
        )

    org_prefix = str(organization_id)
    # Reject explicit cross-organization UUID prefix attempts.
    if parts[0] != org_prefix:
        try:
            UUID(parts[0])
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-organization storage path access is forbidden.",
            )
        except ValueError:
            return f"{org_prefix}/{'/'.join(parts)}"

    return "/".join(parts)


def create_short_lived_signed_url(
    *,
    settings: Settings,
    bucket: str,
    scoped_path: str,
    action: str,
) -> str:
    """Generate a short-lived signed URL using server-side SUPABASE_SECRET_KEY."""
    secret_key = settings.effective_supabase_secret_key
    if not settings.SUPABASE_URL or not secret_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Supabase storage credentials are not configured on the backend.",
        )

    base_url = settings.SUPABASE_URL.rstrip("/")
    headers = {
        "apikey": secret_key,
        "Authorization": f"Bearer {secret_key}",
        "Content-Type": "application/json",
    }

    if action == "upload":
        endpoint = f"{base_url}/storage/v1/object/upload/sign/{bucket}/{scoped_path}"
        body: dict[str, int] = {}
    else:
        endpoint = f"{base_url}/storage/v1/object/sign/{bucket}/{scoped_path}"
        body = {"expiresIn": settings.SIGNED_URL_TTL_SECONDS}

    try:
        with httpx.Client(timeout=8.0) as client:
            response = client.post(endpoint, headers=headers, json=body)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unable to reach Supabase Storage signing API.",
        ) from exc

    if response.status_code >= 400:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Supabase Storage rejected signing request ({response.status_code}).",
        )

    payload = response.json()
    signed_relative = payload.get("signedURL") or payload.get("url")
    if not signed_relative:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Supabase Storage response missing signed URL.",
        )

    if str(signed_relative).startswith("http"):
        return str(signed_relative)
    return f"{base_url}/storage/v1{signed_relative}"

"""Digital forensics case workflow, evidence validation, SHA-256 hashing, and custody chain."""

import hashlib
import json
import mimetypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
from uuid import UUID

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.organization import Profile
from app.models.soc import (
    Alert,
    ChainOfCustody,
    EvidenceAccessLog,
    EvidenceFile,
    EvidenceHash,
    ForensicCase,
    Incident,
    IncidentAlert,
    IncidentTimeline,
    InvestigationNote,
    ReportRecord,
    SecurityEvent,
)
from app.schemas.forensics import (
    ChainOfCustodyEntryOut,
    CustodyTransferRequest,
    EvidenceAccessLogOut,
    EvidenceDetailOut,
    EvidenceFileOut,
    EvidenceSignedUrlOut,
    EvidenceVerificationResultOut,
    ForensicCaseCreateRequest,
    ForensicCaseDetailOut,
    ForensicCaseOut,
    ForensicCaseUpdateRequest,
    ForensicNoteCreateRequest,
    ForensicNoteOut,
    ReconstructedTimelineEventOut,
    ReportRecordOut,
)
from app.services.audit_service import record_audit_event
from app.services.evidence_storage import (
    generate_randomized_storage_path,
    issue_evidence_download_url,
    read_private_bytes,
    sanitize_original_filename,
    upload_private_bytes,
)
from app.services.incident_service import validate_org_assignee

GENESIS_CUSTODY_HASH = "0" * 64

ACADEMIC_PROTOTYPE_DISCLAIMER = (
    "ACADEMIC PROTOTYPE NOTICE: CyberSentinel AI provides tamper-evident SHA-256 "
    "integrity verification and append-only chain-of-custody records for educational "
    "and research purposes, and does not guarantee legal admissibility."
)

# Strictly permitted forensic evidence extensions (no executables or active scripts)
ALLOWED_EVIDENCE_EXTENSIONS = {
    ".pcap",
    ".pcapng",
    ".cap",
    ".log",
    ".txt",
    ".json",
    ".ndjson",
    ".csv",
    ".xml",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".evtx",
    ".dmp",
    ".raw",
    ".img",
    ".tar",
    ".gz",
    ".zip",
}

FORBIDDEN_EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".vbs",
    ".js",
    ".mjs",
    ".msi",
    ".scr",
    ".pif",
    ".com",
    ".jar",
    ".hta",
}

_EXT_TO_ARTIFACT_AND_CATEGORY: Dict[str, Tuple[str, str]] = {
    ".pcap": ("pcap", "network_capture"),
    ".pcapng": ("pcap", "network_capture"),
    ".cap": ("pcap", "network_capture"),
    ".dmp": ("memory_dump", "volatile_memory"),
    ".raw": ("disk_image", "disk_artifact"),
    ".img": ("disk_image", "disk_artifact"),
    ".log": ("log_bundle", "log_archive"),
    ".txt": ("log_bundle", "log_archive"),
    ".json": ("telemetry", "log_archive"),
    ".ndjson": ("telemetry", "log_archive"),
    ".csv": ("telemetry", "log_archive"),
    ".xml": ("zap_report", "security_report"),
    ".evtx": ("log_bundle", "host_artifact"),
    ".pdf": ("document", "document"),
    ".png": ("image", "host_artifact"),
    ".jpg": ("image", "host_artifact"),
    ".jpeg": ("image", "host_artifact"),
    ".zip": ("log_bundle", "log_archive"),
    ".tar": ("log_bundle", "log_archive"),
    ".gz": ("log_bundle", "log_archive"),
}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _profile_lookup(db: Session, user_ids: List[UUID | None]) -> Dict[UUID, str]:
    clean = list({uid for uid in user_ids if uid is not None})
    if not clean:
        return {}
    rows = db.scalars(select(Profile).where(Profile.id.in_(clean))).all()
    return {r.id: (r.full_name or r.email) for r in rows}


def detect_mime_and_metadata(filename: str, data: bytes) -> Tuple[str, Dict[str, Any]]:
    """Detect safe MIME type via magic signatures and extract non-executing metadata."""
    ext = Path(filename).suffix.lower()
    magic = "unknown"
    detected_mime, _ = mimetypes.guess_type(filename)

    if data.startswith(b"%PDF-"):
        magic = "PDF"
        detected_mime = "application/pdf"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        magic = "PNG"
        detected_mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        magic = "JPEG"
        detected_mime = "image/jpeg"
    elif data.startswith(b"PK\x03\x04"):
        magic = "ZIP"
        detected_mime = "application/zip"
    elif data.startswith(b"\x1f\x8b"):
        magic = "GZIP"
        detected_mime = "application/gzip"
    elif data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
        magic = "PCAP"
        detected_mime = "application/vnd.tcpdump.pcap"
    elif data.startswith(b"ElfFile\x00"):
        magic = "EVTX"
        detected_mime = "application/x-ms-evtx"

    is_utf8 = False
    line_count: int | None = None
    json_records_count: int | None = None
    if ext in {".log", ".txt", ".json", ".ndjson", ".csv", ".xml"}:
        try:
            text = data.decode("utf-8")
            is_utf8 = True
            line_count = len(text.splitlines())
            if ext == ".json":
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, list):
                        json_records_count = len(parsed)
                    elif isinstance(parsed, dict):
                        json_records_count = 1
                    detected_mime = "application/json"
                except json.JSONDecodeError:
                    pass
            elif ext == ".csv":
                detected_mime = "text/csv"
            elif ext == ".xml":
                detected_mime = "application/xml"
            elif not detected_mime:
                detected_mime = "text/plain"
            if magic == "unknown":
                magic = "UTF8_TEXT"
        except UnicodeDecodeError:
            is_utf8 = False

    if not detected_mime:
        detected_mime = "application/octet-stream"

    metadata: Dict[str, Any] = {
        "extension": ext,
        "detected_mime_type": detected_mime,
        "magic_signature": magic,
        "size_bytes": len(data),
        "is_utf8_text": is_utf8,
        "line_count": line_count,
        "json_records_count": json_records_count,
        "ai_external_transfer": False,
        "execution_policy": "never_execute",
    }
    return detected_mime, metadata


def compute_custody_record_hash(
    *,
    previous_hash: str,
    evidence_file_id: UUID,
    actor_id: UUID | None,
    action: str,
    recorded_at_iso: str,
    evidence_sha256: str,
    notes: str | None,
) -> str:
    """Compute a deterministic SHA-256 link hash for an append-only custody entry."""
    canonical_payload = {
        "previous_hash": previous_hash,
        "evidence_file_id": str(evidence_file_id),
        "actor_id": str(actor_id) if actor_id else None,
        "action": action,
        "recorded_at_iso": recorded_at_iso,
        "evidence_sha256": evidence_sha256,
        "notes": notes or "",
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_custody_chain(
    records: List[ChainOfCustody], evidence_sha256: str
) -> Tuple[bool, List[str]]:
    """Recompute every hash link across append-only custody records and detect tampering."""
    if not records:
        return False, ["No chain-of-custody records exist for this evidence artifact."]

    issues: List[str] = []
    expected_prev = GENESIS_CUSTODY_HASH

    for idx, rec in enumerate(records):
        meta = dict(rec.metadata_json or {})
        rec_prev = rec.previous_hash or GENESIS_CUSTODY_HASH
        rec_curr = rec.current_hash or rec.signature_hash or ""
        recorded_at_iso = str(
            meta.get("recorded_at_iso") or _ensure_utc(rec.recorded_at).isoformat()
        )
        baseline_file_sha = str(meta.get("evidence_sha256") or evidence_sha256)

        if rec_prev != expected_prev:
            issues.append(
                f"Custody link #{idx + 1} ({rec.id}) previous_hash mismatch: "
                f"expected {expected_prev[:12]}..., found {rec_prev[:12]}..."
            )

        recomputed_curr = compute_custody_record_hash(
            previous_hash=rec_prev,
            evidence_file_id=rec.evidence_file_id,
            actor_id=rec.actor_id,
            action=rec.action,
            recorded_at_iso=recorded_at_iso,
            evidence_sha256=baseline_file_sha,
            notes=rec.notes,
        )
        if not rec_curr or rec_curr != recomputed_curr:
            issues.append(
                f"Custody link #{idx + 1} ({rec.id}) current_hash mismatch: "
                f"expected {recomputed_curr[:12]}..., found {rec_curr[:12]}..."
            )

        expected_prev = rec_curr or recomputed_curr

    return len(issues) == 0, issues


def _append_custody_link(
    db: Session,
    *,
    organization_id: UUID,
    evidence: EvidenceFile,
    actor_id: UUID | None,
    action: str,
    notes: str | None,
    evidence_sha256: str,
) -> ChainOfCustody:
    latest = db.scalar(
        select(ChainOfCustody)
        .where(
            ChainOfCustody.organization_id == organization_id,
            ChainOfCustody.evidence_file_id == evidence.id,
        )
        .order_by(ChainOfCustody.recorded_at.desc())
        .limit(1)
    )
    prev_hash = (
        (latest.current_hash or latest.signature_hash or GENESIS_CUSTODY_HASH)
        if latest
        else GENESIS_CUSTODY_HASH
    )
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    curr_hash = compute_custody_record_hash(
        previous_hash=prev_hash,
        evidence_file_id=evidence.id,
        actor_id=actor_id,
        action=action,
        recorded_at_iso=now_iso,
        evidence_sha256=evidence_sha256,
        notes=notes,
    )
    entry = ChainOfCustody(
        organization_id=organization_id,
        evidence_file_id=evidence.id,
        actor_id=actor_id,
        action=action,
        notes=notes,
        signature_hash=curr_hash,
        previous_hash=prev_hash,
        current_hash=curr_hash,
        metadata_json={
            "recorded_at_iso": now_iso,
            "evidence_sha256": evidence_sha256,
        },
        recorded_at=now,
    )
    db.add(entry)
    return entry


def _log_evidence_access(
    db: Session,
    *,
    organization_id: UUID,
    evidence_id: UUID,
    actor_id: UUID | None,
    access_type: str,
    ip_address: str | None = None,
    details: Dict[str, Any] | None = None,
) -> None:
    db.add(
        EvidenceAccessLog(
            organization_id=organization_id,
            evidence_file_id=evidence_id,
            actor_id=actor_id,
            access_type=access_type,
            ip_address=ip_address,
            details=details or {},
        )
    )


def _generate_forensic_case_number(db: Session, organization_id: UUID) -> str:
    year = datetime.now(timezone.utc).year
    count = int(
        db.scalar(
            select(func.count(ForensicCase.id)).where(
                ForensicCase.organization_id == organization_id
            )
        )
        or 0
    )
    seq = count + 1
    while True:
        candidate = f"FOR-{year}-{seq:04d}"
        exists = db.scalar(
            select(ForensicCase.id).where(
                ForensicCase.organization_id == organization_id,
                ForensicCase.case_number == candidate,
            )
        )
        if exists is None:
            return candidate
        seq += 1


def to_evidence_out(
    row: EvidenceFile, names: Dict[UUID, str] | None = None
) -> EvidenceFileOut:
    lookup = names or {}
    return EvidenceFileOut(
        id=row.id,
        organization_id=row.organization_id,
        case_id=row.forensic_case_id,
        incident_id=row.incident_id,
        original_filename=row.original_filename or row.file_name,
        storage_location=f"{row.storage_bucket}/{row.storage_path}",
        artifact_type=row.artifact_type,
        category=row.category,
        mime_type=row.mime_type,
        file_size_bytes=row.file_size_bytes,
        sha256_hash=row.sha256_hash or "",
        uploaded_by=row.uploaded_by,
        uploaded_by_name=lookup.get(row.uploaded_by) if row.uploaded_by else None,
        collection_timestamp=row.uploaded_at,
        integrity_status=row.integrity_status,
        last_verified_at=row.last_verified_at,
    )


def to_forensic_case_out(
    row: ForensicCase,
    *,
    incident: Incident | None = None,
    names: Dict[UUID, str] | None = None,
    evidence_stats: Tuple[int, int, int] = (0, 0, 0),
) -> ForensicCaseOut:
    lookup = names or {}
    total_ev, verified_ev, mismatch_ev = evidence_stats
    return ForensicCaseOut(
        id=row.id,
        organization_id=row.organization_id,
        incident_id=row.incident_id,
        incident_case_number=incident.case_number if incident else None,
        incident_title=incident.title if incident else None,
        case_number=row.case_number,
        title=row.title,
        summary=row.summary,
        priority=row.priority,
        status=row.status,
        lead_examiner_id=row.lead_examiner_id,
        lead_examiner_name=(
            lookup.get(row.lead_examiner_id) if row.lead_examiner_id else None
        ),
        evidence_count=total_ev,
        verified_evidence_count=verified_ev,
        mismatch_evidence_count=mismatch_ev,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def list_forensic_cases(db: Session, organization_id: UUID) -> List[ForensicCaseOut]:
    cases = list(
        db.scalars(
            select(ForensicCase)
            .where(ForensicCase.organization_id == organization_id)
            .order_by(ForensicCase.updated_at.desc())
        ).all()
    )
    if not cases:
        return []

    inc_ids = list({c.incident_id for c in cases})
    incidents = {
        i.id: i
        for i in db.scalars(select(Incident).where(Incident.id.in_(inc_ids))).all()
    }
    names = _profile_lookup(db, [c.lead_examiner_id for c in cases])

    ev_rows = list(
        db.scalars(
            select(EvidenceFile).where(
                EvidenceFile.organization_id == organization_id,
                EvidenceFile.forensic_case_id.in_([c.id for c in cases]),
            )
        ).all()
    )
    stats: Dict[UUID, List[int]] = {c.id: [0, 0, 0] for c in cases}
    for ev in ev_rows:
        if ev.forensic_case_id and ev.forensic_case_id in stats:
            stats[ev.forensic_case_id][0] += 1
            if ev.integrity_status == "verified":
                stats[ev.forensic_case_id][1] += 1
            elif ev.integrity_status == "mismatch":
                stats[ev.forensic_case_id][2] += 1

    return [
        to_forensic_case_out(
            c,
            incident=incidents.get(c.incident_id),
            names=names,
            evidence_stats=(stats[c.id][0], stats[c.id][1], stats[c.id][2]),
        )
        for c in cases
    ]


def create_forensic_case(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    payload: ForensicCaseCreateRequest,
    ip_address: str | None = None,
) -> ForensicCaseOut:
    """Create a digital forensic case linked to an existing organization incident."""
    incident = db.scalar(
        select(Incident).where(
            Incident.id == payload.incident_id,
            Incident.organization_id == organization_id,
        )
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Associated security incident not found in active organization.",
        )

    validate_org_assignee(db, organization_id, payload.lead_examiner_id)
    case_number = (
        payload.case_number.strip()
        if payload.case_number
        else _generate_forensic_case_number(db, organization_id)
    )
    dup = db.scalar(
        select(ForensicCase.id).where(
            ForensicCase.organization_id == organization_id,
            ForensicCase.case_number == case_number,
        )
    )
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Forensic case number '{case_number}' already exists.",
        )

    case = ForensicCase(
        organization_id=organization_id,
        incident_id=incident.id,
        case_number=case_number,
        title=payload.title.strip(),
        summary=payload.summary,
        priority=payload.priority,
        status="open",
        lead_examiner_id=payload.lead_examiner_id or actor_id,
        created_by=actor_id,
        findings=payload.findings,
        limitations=payload.limitations
        or (
            "Analysis covers collected digital artifacts only; volatile state not "
            "captured prior to acquisition cannot be retroactively verified."
        ),
        recommendations=payload.recommendations,
    )
    db.add(case)
    db.flush()

    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=incident.id,
            actor_id=actor_id,
            event_type="FORENSIC_CASE_OPENED",
            description=f"Opened forensic investigation {case.case_number}: {case.title}.",
            metadata_json={"forensic_case_id": str(case.id), "case_number": case.case_number},
        )
    )
    db.commit()
    db.refresh(case)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="FORENSIC_CASE_CREATED",
        resource_type="forensic_case",
        resource_id=case.id,
        ip_address=ip_address,
        metadata={"case_number": case.case_number, "incident_id": str(incident.id)},
    )

    names = _profile_lookup(db, [case.lead_examiner_id])
    return to_forensic_case_out(case, incident=incident, names=names)


def update_forensic_case(
    db: Session,
    *,
    organization_id: UUID,
    case_id: UUID,
    actor_id: UUID,
    payload: ForensicCaseUpdateRequest,
    ip_address: str | None = None,
) -> ForensicCaseOut:
    """Update forensic findings, status, examiner assignment, limitations, or recommendations."""
    case = db.scalar(
        select(ForensicCase).where(
            ForensicCase.id == case_id,
            ForensicCase.organization_id == organization_id,
        )
    )
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic case not found in active organization.",
        )

    if payload.status is not None:
        case.status = payload.status
    if payload.priority is not None:
        case.priority = payload.priority
    if payload.title is not None:
        case.title = payload.title.strip()
    if payload.summary is not None:
        case.summary = payload.summary
    if payload.unassign:
        case.lead_examiner_id = None
    elif payload.lead_examiner_id is not None:
        validate_org_assignee(db, organization_id, payload.lead_examiner_id)
        case.lead_examiner_id = payload.lead_examiner_id
    if payload.findings is not None:
        case.findings = payload.findings
    if payload.limitations is not None:
        case.limitations = payload.limitations
    if payload.recommendations is not None:
        case.recommendations = payload.recommendations

    db.add(case)
    db.commit()
    db.refresh(case)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="FORENSIC_CASE_UPDATED",
        resource_type="forensic_case",
        resource_id=case.id,
        ip_address=ip_address,
        metadata={"status": case.status},
    )

    incident = db.scalar(select(Incident).where(Incident.id == case.incident_id))
    names = _profile_lookup(db, [case.lead_examiner_id])
    return to_forensic_case_out(case, incident=incident, names=names)


async def upload_forensic_evidence(
    db: Session,
    *,
    settings: Settings,
    organization_id: UUID,
    actor_id: UUID,
    file: UploadFile,
    case_id: UUID | None = None,
    incident_id: UUID | None = None,
    artifact_type: str | None = None,
    category: str | None = None,
    notes: str | None = None,
    ip_address: str | None = None,
) -> EvidenceFileOut:
    """Validate, hash (SHA-256), extract metadata, store privately, and initialize custody."""
    case: ForensicCase | None = None
    if case_id is not None:
        case = db.scalar(
            select(ForensicCase).where(
                ForensicCase.id == case_id,
                ForensicCase.organization_id == organization_id,
            )
        )
        if case is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Forensic case not found in active organization.",
            )
        resolved_incident_id = case.incident_id
    elif incident_id is not None:
        inc = db.scalar(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == organization_id,
            )
        )
        if inc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found in active organization.",
            )
        resolved_incident_id = inc.id
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either case_id or incident_id must be specified for evidence upload.",
        )

    clean_filename = sanitize_original_filename(file.filename)
    ext = Path(clean_filename).suffix.lower()

    if ext in FORBIDDEN_EXECUTABLE_EXTENSIONS or ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="EVIDENCE_UPLOAD_REJECTED",
            resource_type="evidence_file",
            outcome="denied",
            ip_address=ip_address,
            metadata={"filename": clean_filename, "extension": ext},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Disallowed or executable file extension '{ext or 'none'}'. "
                f"Only permitted forensic formats are allowed."
            ),
        )

    raw_bytes = await file.read()
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Evidence file cannot be empty.",
        )
    if len(raw_bytes) > settings.MAX_EVIDENCE_FILE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Evidence file exceeds maximum limit of "
                f"{settings.MAX_EVIDENCE_FILE_BYTES} bytes."
            ),
        )

    sha256_digest = hashlib.sha256(raw_bytes).hexdigest()
    detected_mime, extracted_meta = detect_mime_and_metadata(clean_filename, raw_bytes)
    default_art_type, default_cat = _EXT_TO_ARTIFACT_AND_CATEGORY.get(
        ext, ("other", "host_artifact")
    )
    resolved_artifact_type = artifact_type or default_art_type
    resolved_category = category or default_cat

    scope_id = case.id if case else resolved_incident_id
    randomized_path = generate_randomized_storage_path(
        organization_id=organization_id,
        scope_folder="cases" if case else "incidents",
        scope_id=scope_id,
        extension=ext,
    )

    storage_uri = upload_private_bytes(
        settings=settings,
        bucket="evidence",
        scoped_path=randomized_path,
        data=raw_bytes,
        content_type=detected_mime,
    )

    now = datetime.now(timezone.utc)
    extracted_meta["storage_uri"] = storage_uri
    extracted_meta["collected_utc"] = now.isoformat()
    extracted_meta["original_filename"] = clean_filename

    ev = EvidenceFile(
        organization_id=organization_id,
        incident_id=resolved_incident_id,
        forensic_case_id=case.id if case else None,
        file_name=clean_filename,
        original_filename=clean_filename,
        artifact_type=resolved_artifact_type,
        category=resolved_category,
        storage_bucket="evidence",
        storage_path=randomized_path,
        mime_type=detected_mime,
        file_size_bytes=len(raw_bytes),
        sha256_hash=sha256_digest,
        integrity_status="verified",
        metadata_json=extracted_meta,
        last_verified_at=now,
        uploaded_by=actor_id,
        uploaded_at=now,
    )
    db.add(ev)
    db.flush()

    db.add(
        EvidenceHash(
            organization_id=organization_id,
            evidence_file_id=ev.id,
            algorithm="sha256",
            digest=sha256_digest,
            verified=True,
            verified_at=now,
        )
    )

    custody_notes = (
        notes.strip()
        if notes and notes.strip()
        else f"Initial acquisition & SHA-256 verification of {clean_filename}."
    )
    _append_custody_link(
        db,
        organization_id=organization_id,
        evidence=ev,
        actor_id=actor_id,
        action="uploaded",
        notes=custody_notes,
        evidence_sha256=sha256_digest,
    )

    _log_evidence_access(
        db,
        organization_id=organization_id,
        evidence_id=ev.id,
        actor_id=actor_id,
        access_type="uploaded",
        ip_address=ip_address,
        details={"sha256": sha256_digest, "size_bytes": len(raw_bytes)},
    )

    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=resolved_incident_id,
            actor_id=actor_id,
            event_type="EVIDENCE_UPLOADED",
            description=(
                f"Uploaded forensic evidence '{clean_filename}' "
                f"(SHA-256: {sha256_digest[:16]}..., {len(raw_bytes)} bytes)."
            ),
            metadata_json={"evidence_id": str(ev.id), "sha256": sha256_digest},
            occurred_at=now,
        )
    )

    if case and case.status == "open":
        case.status = "in_analysis"
        db.add(case)

    db.commit()
    db.refresh(ev)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="EVIDENCE_UPLOADED",
        resource_type="evidence_file",
        resource_id=ev.id,
        ip_address=ip_address,
        metadata={
            "original_filename": clean_filename,
            "sha256": sha256_digest,
            "mime_type": detected_mime,
            "size_bytes": len(raw_bytes),
            "case_id": str(case.id) if case else None,
        },
    )

    names = _profile_lookup(db, [ev.uploaded_by])
    return to_evidence_out(ev, names)


def list_evidence_files(
    db: Session,
    *,
    organization_id: UUID,
    case_id: UUID | None = None,
    incident_id: UUID | None = None,
    category: str | None = None,
    integrity_status: str | None = None,
    q: str | None = None,
) -> List[EvidenceFileOut]:
    stmt = select(EvidenceFile).where(EvidenceFile.organization_id == organization_id)
    if case_id is not None:
        stmt = stmt.where(EvidenceFile.forensic_case_id == case_id)
    if incident_id is not None:
        stmt = stmt.where(EvidenceFile.incident_id == incident_id)
    if category and category != "all":
        stmt = stmt.where(EvidenceFile.category == category)
    if integrity_status and integrity_status != "all":
        stmt = stmt.where(EvidenceFile.integrity_status == integrity_status)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        stmt = stmt.where(
            EvidenceFile.file_name.ilike(needle)
            | EvidenceFile.sha256_hash.ilike(needle)
            | EvidenceFile.category.ilike(needle)
        )

    rows = list(db.scalars(stmt.order_by(EvidenceFile.uploaded_at.desc())).all())
    names = _profile_lookup(db, [r.uploaded_by for r in rows])
    return [to_evidence_out(r, names) for r in rows]


def get_evidence_detail(
    db: Session,
    *,
    organization_id: UUID,
    evidence_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> EvidenceDetailOut:
    """Return full evidence details, custody chain verification, and log view access."""
    ev = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == evidence_id,
            EvidenceFile.organization_id == organization_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence file not found in active organization.",
        )

    _log_evidence_access(
        db,
        organization_id=organization_id,
        evidence_id=ev.id,
        actor_id=actor_id,
        access_type="viewed_metadata",
        ip_address=ip_address,
        details={"integrity_status": ev.integrity_status},
    )
    db.commit()

    custody_rows = list(
        db.scalars(
            select(ChainOfCustody)
            .where(
                ChainOfCustody.organization_id == organization_id,
                ChainOfCustody.evidence_file_id == ev.id,
            )
            .order_by(ChainOfCustody.recorded_at.asc())
        ).all()
    )
    access_rows = list(
        db.scalars(
            select(EvidenceAccessLog)
            .where(
                EvidenceAccessLog.organization_id == organization_id,
                EvidenceAccessLog.evidence_file_id == ev.id,
            )
            .order_by(EvidenceAccessLog.accessed_at.desc())
            .limit(100)
        ).all()
    )

    user_ids: List[UUID | None] = [ev.uploaded_by]
    user_ids.extend([c.actor_id for c in custody_rows])
    user_ids.extend([a.actor_id for a in access_rows])
    names = _profile_lookup(db, user_ids)

    baseline_sha = ev.sha256_hash or ""
    chain_valid, chain_issues = verify_custody_chain(custody_rows, baseline_sha)

    base = to_evidence_out(ev, names)
    return EvidenceDetailOut(
        **base.model_dump(),
        metadata=dict(ev.metadata_json or {}),
        custody_chain_valid=chain_valid,
        custody_chain_issues=chain_issues,
        chain_of_custody=[
            ChainOfCustodyEntryOut(
                id=c.id,
                evidence_file_id=c.evidence_file_id,
                actor_id=c.actor_id,
                actor_name=names.get(c.actor_id) if c.actor_id else "System",
                action=c.action,
                notes=c.notes,
                previous_hash=c.previous_hash or GENESIS_CUSTODY_HASH,
                current_hash=c.current_hash or c.signature_hash or "",
                recorded_at=c.recorded_at,
            )
            for c in custody_rows
        ],
        access_history=[
            EvidenceAccessLogOut(
                id=a.id,
                evidence_file_id=a.evidence_file_id,
                actor_id=a.actor_id,
                actor_name=names.get(a.actor_id) if a.actor_id else "System",
                access_type=a.access_type,
                ip_address=a.ip_address,
                details=dict(a.details or {}),
                accessed_at=a.accessed_at,
            )
            for a in access_rows
        ],
    )


def verify_evidence_integrity(
    db: Session,
    *,
    settings: Settings,
    organization_id: UUID,
    evidence_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> EvidenceVerificationResultOut:
    """Re-download private evidence bytes, recompute SHA-256, and verify custody chain."""
    ev = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == evidence_id,
            EvidenceFile.organization_id == organization_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence file not found in active organization.",
        )

    hash_row = db.scalar(
        select(EvidenceHash).where(
            EvidenceHash.organization_id == organization_id,
            EvidenceHash.evidence_file_id == ev.id,
            EvidenceHash.algorithm == "sha256",
        )
    )
    expected_sha = hash_row.digest if hash_row else (ev.sha256_hash or "")

    custody_rows = list(
        db.scalars(
            select(ChainOfCustody)
            .where(
                ChainOfCustody.organization_id == organization_id,
                ChainOfCustody.evidence_file_id == ev.id,
            )
            .order_by(ChainOfCustody.recorded_at.asc())
        ).all()
    )
    chain_valid, chain_issues = verify_custody_chain(custody_rows, expected_sha)

    now = datetime.now(timezone.utc)
    recomputed_sha: str | None = None
    hash_matched = False

    try:
        stored_bytes = read_private_bytes(
            settings=settings,
            bucket=ev.storage_bucket,
            scoped_path=ev.storage_path,
        )
        recomputed_sha = hashlib.sha256(stored_bytes).hexdigest()
        hash_matched = bool(expected_sha) and (recomputed_sha == expected_sha)
    except HTTPException:
        ev.integrity_status = "unavailable"
        ev.last_verified_at = now
        db.add(ev)
        db.commit()
        return EvidenceVerificationResultOut(
            evidence_id=ev.id,
            original_filename=ev.original_filename or ev.file_name,
            integrity_status="unavailable",
            hash_matched=False,
            custody_chain_valid=chain_valid,
            expected_sha256=expected_sha,
            recomputed_sha256=None,
            custody_chain_issues=chain_issues,
            verified_at=now,
            message="Evidence object could not be retrieved from private storage.",
        )

    final_status = "verified" if (hash_matched and chain_valid) else "mismatch"
    ev.integrity_status = final_status
    ev.last_verified_at = now
    db.add(ev)

    if hash_row is not None:
        hash_row.verified = final_status == "verified"
        hash_row.verified_at = now
        db.add(hash_row)

    custody_note = (
        f"Integrity verified cleanly (SHA-256={recomputed_sha[:16]}...)."
        if final_status == "verified"
        else (
            f"INTEGRITY MISMATCH: expected SHA-256={expected_sha[:16]}..., "
            f"recomputed={recomputed_sha[:16]}...; chain_valid={chain_valid}"
        )
    )
    _append_custody_link(
        db,
        organization_id=organization_id,
        evidence=ev,
        actor_id=actor_id,
        action="verified",
        notes=custody_note,
        evidence_sha256=expected_sha or recomputed_sha,
    )
    _log_evidence_access(
        db,
        organization_id=organization_id,
        evidence_id=ev.id,
        actor_id=actor_id,
        access_type="integrity_verified" if final_status == "verified" else "integrity_mismatch",
        ip_address=ip_address,
        details={
            "expected_sha256": expected_sha,
            "recomputed_sha256": recomputed_sha,
            "hash_matched": hash_matched,
            "custody_chain_valid": chain_valid,
        },
    )
    db.commit()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="EVIDENCE_INTEGRITY_VERIFIED"
        if final_status == "verified"
        else "EVIDENCE_INTEGRITY_MISMATCH",
        resource_type="evidence_file",
        resource_id=ev.id,
        outcome="allowed" if final_status == "verified" else "error",
        ip_address=ip_address,
        metadata={
            "hash_matched": hash_matched,
            "custody_chain_valid": chain_valid,
            "expected_sha256": expected_sha,
            "recomputed_sha256": recomputed_sha,
        },
    )

    msg = (
        "Evidence SHA-256 digest and append-only chain of custody verified intact."
        if final_status == "verified"
        else "TAMPER ALERT: Recomputed SHA-256 or chain-of-custody verification failed."
    )
    return EvidenceVerificationResultOut(
        evidence_id=ev.id,
        original_filename=ev.original_filename or ev.file_name,
        integrity_status=final_status,  # type: ignore[arg-type]
        hash_matched=hash_matched,
        custody_chain_valid=chain_valid,
        expected_sha256=expected_sha,
        recomputed_sha256=recomputed_sha,
        custody_chain_issues=chain_issues,
        verified_at=now,
        message=msg,
    )


def append_custody_transfer(
    db: Session,
    *,
    organization_id: UUID,
    evidence_id: UUID,
    actor_id: UUID,
    payload: CustodyTransferRequest,
    ip_address: str | None = None,
) -> ChainOfCustodyEntryOut:
    """Append a deterministic hash-chained custody action onto an evidence artifact."""
    ev = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == evidence_id,
            EvidenceFile.organization_id == organization_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence file not found in active organization.",
        )

    entry = _append_custody_link(
        db,
        organization_id=organization_id,
        evidence=ev,
        actor_id=actor_id,
        action=payload.action,
        notes=payload.notes.strip(),
        evidence_sha256=ev.sha256_hash or "",
    )
    _log_evidence_access(
        db,
        organization_id=organization_id,
        evidence_id=ev.id,
        actor_id=actor_id,
        access_type="custody_recorded",
        ip_address=ip_address,
        details={"action": payload.action},
    )
    db.commit()
    db.refresh(entry)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="EVIDENCE_CUSTODY_APPENDED",
        resource_type="evidence_file",
        resource_id=ev.id,
        ip_address=ip_address,
        metadata={"action": payload.action, "current_hash": entry.current_hash},
    )

    names = _profile_lookup(db, [entry.actor_id])
    return ChainOfCustodyEntryOut(
        id=entry.id,
        evidence_file_id=entry.evidence_file_id,
        actor_id=entry.actor_id,
        actor_name=names.get(entry.actor_id) if entry.actor_id else "System",
        action=entry.action,
        notes=entry.notes,
        previous_hash=entry.previous_hash or GENESIS_CUSTODY_HASH,
        current_hash=entry.current_hash or entry.signature_hash or "",
        recorded_at=entry.recorded_at,
    )


def issue_signed_evidence_url(
    db: Session,
    *,
    settings: Settings,
    organization_id: UUID,
    evidence_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> EvidenceSignedUrlOut:
    """Issue a short-lived signed download URL and record custody + access history."""
    ev = db.scalar(
        select(EvidenceFile).where(
            EvidenceFile.id == evidence_id,
            EvidenceFile.organization_id == organization_id,
        )
    )
    if ev is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence file not found in active organization.",
        )

    signed_url = issue_evidence_download_url(
        settings=settings,
        bucket=ev.storage_bucket,
        scoped_path=ev.storage_path,
        evidence_or_report_id=ev.id,
        resource_kind="evidence",
    )

    _append_custody_link(
        db,
        organization_id=organization_id,
        evidence=ev,
        actor_id=actor_id,
        action="accessed",
        notes=f"Short-lived signed URL requested for {ev.original_filename or ev.file_name}.",
        evidence_sha256=ev.sha256_hash or "",
    )
    _log_evidence_access(
        db,
        organization_id=organization_id,
        evidence_id=ev.id,
        actor_id=actor_id,
        access_type="signed_download_url",
        ip_address=ip_address,
        details={"expires_in_seconds": settings.SIGNED_URL_TTL_SECONDS},
    )
    db.commit()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="EVIDENCE_SIGNED_URL_ISSUED",
        resource_type="evidence_file",
        resource_id=ev.id,
        ip_address=ip_address,
        metadata={"storage_path": ev.storage_path},
    )

    return EvidenceSignedUrlOut(
        evidence_id=ev.id,
        bucket=ev.storage_bucket,
        scoped_path=ev.storage_path,
        expires_in_seconds=settings.SIGNED_URL_TTL_SECONDS,
        signed_url=signed_url,
    )


def reconstruct_case_timeline(
    db: Session,
    *,
    organization_id: UUID,
    case_id: UUID,
    actor_id: UUID | None = None,
) -> List[ReconstructedTimelineEventOut]:
    """Aggregate incident timeline, correlated alerts/events, evidence, custody, and notes."""
    case = db.scalar(
        select(ForensicCase).where(
            ForensicCase.id == case_id,
            ForensicCase.organization_id == organization_id,
        )
    )
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic case not found in active organization.",
        )

    entries: List[Tuple[datetime, ReconstructedTimelineEventOut]] = []

    # 1. Incident timeline events
    inc_tl = db.scalars(
        select(IncidentTimeline).where(
            IncidentTimeline.organization_id == organization_id,
            IncidentTimeline.incident_id == case.incident_id,
        )
    ).all()
    for row in inc_tl:
        ts = _ensure_utc(row.occurred_at)
        entries.append(
            (
                ts,
                ReconstructedTimelineEventOut(
                    timestamp=ts.isoformat(),
                    source="incident_timeline",
                    event_type=row.event_type,
                    description=row.description,
                    reference_id=str(row.id),
                ),
            )
        )

    # 2. Linked alerts & underlying security events
    alert_ids = list(
        db.scalars(
            select(IncidentAlert.alert_id).where(
                IncidentAlert.organization_id == organization_id,
                IncidentAlert.incident_id == case.incident_id,
            )
        ).all()
    )
    if alert_ids:
        alerts = list(
            db.scalars(
                select(Alert).where(
                    Alert.organization_id == organization_id,
                    Alert.id.in_(alert_ids),
                )
            ).all()
        )
        ev_uuid_set: set[UUID] = set()
        for al in alerts:
            ts = _ensure_utc(al.detected_at)
            entries.append(
                (
                    ts,
                    ReconstructedTimelineEventOut(
                        timestamp=ts.isoformat(),
                        source=f"alert:{al.source}",
                        event_type=f"ALERT_{al.severity.upper()}",
                        description=al.title,
                        reference_id=str(al.id),
                    ),
                )
            )
            if al.event_id:
                ev_uuid_set.add(al.event_id)
            for eid in al.linked_event_ids or []:
                try:
                    ev_uuid_set.add(UUID(str(eid)))
                except ValueError:
                    continue

        if ev_uuid_set:
            sec_events = db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.organization_id == organization_id,
                    SecurityEvent.id.in_(list(ev_uuid_set)),
                )
            ).all()
            for se in sec_events:
                ts = _ensure_utc(se.occurred_at)
                entries.append(
                    (
                        ts,
                        ReconstructedTimelineEventOut(
                            timestamp=ts.isoformat(),
                            source=f"siem:{se.source}",
                            event_type=se.event_category or se.event_type,
                            description=(
                                f"{se.description or se.event_type} "
                                f"({se.hostname or se.source_ip or 'host'})"
                            ),
                            reference_id=str(se.id),
                        ),
                    )
                )

    # 3. Evidence files & Chain of Custody
    ev_files = list(
        db.scalars(
            select(EvidenceFile).where(
                EvidenceFile.organization_id == organization_id,
                (EvidenceFile.forensic_case_id == case.id)
                | (EvidenceFile.incident_id == case.incident_id),
            )
        ).all()
    )
    for ev in ev_files:
        ts = _ensure_utc(ev.uploaded_at)
        entries.append(
            (
                ts,
                ReconstructedTimelineEventOut(
                    timestamp=ts.isoformat(),
                    source="evidence_vault",
                    event_type="EVIDENCE_COLLECTED",
                    description=(
                        f"{ev.original_filename or ev.file_name} "
                        f"[{ev.integrity_status}] SHA-256={((ev.sha256_hash or '')[:16])}..."
                    ),
                    reference_id=str(ev.id),
                ),
            )
        )

    # 4. Investigation notes
    notes = db.scalars(
        select(InvestigationNote).where(
            InvestigationNote.organization_id == organization_id,
            (InvestigationNote.forensic_case_id == case.id)
            | (InvestigationNote.incident_id == case.incident_id),
        )
    ).all()
    for n in notes:
        ts = _ensure_utc(n.created_at)
        entries.append(
            (
                ts,
                ReconstructedTimelineEventOut(
                    timestamp=ts.isoformat(),
                    source="examiner_notes",
                    event_type="FORENSIC_NOTE",
                    description=n.content[:220],
                    reference_id=str(n.id),
                ),
            )
        )

    entries.sort(key=lambda pair: pair[0])
    reconstructed = [item for _, item in entries]
    case.reconstructed_timeline = [r.model_dump() for r in reconstructed]
    db.add(case)
    db.commit()

    if actor_id is not None:
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="FORENSIC_TIMELINE_RECONSTRUCTED",
            resource_type="forensic_case",
            resource_id=case.id,
            metadata={"events_count": len(reconstructed)},
        )
    return reconstructed


def add_forensic_note(
    db: Session,
    *,
    organization_id: UUID,
    case_id: UUID,
    actor_id: UUID,
    payload: ForensicNoteCreateRequest,
    ip_address: str | None = None,
) -> ForensicNoteOut:
    """Attach a forensic investigation note to both the forensic case and linked incident."""
    case = db.scalar(
        select(ForensicCase).where(
            ForensicCase.id == case_id,
            ForensicCase.organization_id == organization_id,
        )
    )
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic case not found in active organization.",
        )

    note = InvestigationNote(
        organization_id=organization_id,
        incident_id=case.incident_id,
        forensic_case_id=case.id,
        author_id=actor_id,
        content=payload.content.strip(),
        is_pinned=payload.is_pinned,
    )
    db.add(note)
    db.add(
        IncidentTimeline(
            organization_id=organization_id,
            incident_id=case.incident_id,
            actor_id=actor_id,
            event_type="FORENSIC_NOTE_ADDED",
            description=f"Forensic note ({case.case_number}): {payload.content.strip()[:120]}",
            metadata_json={"forensic_case_id": str(case.id)},
        )
    )
    db.commit()
    db.refresh(note)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="FORENSIC_NOTE_ADDED",
        resource_type="forensic_case",
        resource_id=case.id,
        ip_address=ip_address,
        metadata={"note_id": str(note.id)},
    )

    names = _profile_lookup(db, [note.author_id])
    return ForensicNoteOut(
        id=note.id,
        incident_id=note.incident_id,
        forensic_case_id=note.forensic_case_id,
        author_id=note.author_id,
        author_name=names.get(note.author_id) if note.author_id else "Examiner",
        content=note.content,
        is_pinned=note.is_pinned,
        created_at=note.created_at,
    )


def get_forensic_case_detail(
    db: Session, *, organization_id: UUID, case_id: UUID
) -> ForensicCaseDetailOut:
    """Fetch complete forensic case workspace payload."""
    case = db.scalar(
        select(ForensicCase).where(
            ForensicCase.id == case_id,
            ForensicCase.organization_id == organization_id,
        )
    )
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic case not found in active organization.",
        )

    incident = db.scalar(select(Incident).where(Incident.id == case.incident_id))
    ev_rows = list(
        db.scalars(
            select(EvidenceFile)
            .where(
                EvidenceFile.organization_id == organization_id,
                (EvidenceFile.forensic_case_id == case.id)
                | (EvidenceFile.incident_id == case.incident_id),
            )
            .order_by(EvidenceFile.uploaded_at.desc())
        ).all()
    )
    note_rows = list(
        db.scalars(
            select(InvestigationNote)
            .where(
                InvestigationNote.organization_id == organization_id,
                (InvestigationNote.forensic_case_id == case.id)
                | (InvestigationNote.incident_id == case.incident_id),
            )
            .order_by(InvestigationNote.is_pinned.desc(), InvestigationNote.created_at.desc())
        ).all()
    )
    report_rows = list(
        db.scalars(
            select(ReportRecord)
            .where(
                ReportRecord.organization_id == organization_id,
                ReportRecord.forensic_case_id == case.id,
            )
            .order_by(ReportRecord.created_at.desc())
        ).all()
    )

    user_ids: List[UUID | None] = [case.lead_examiner_id]
    user_ids.extend([e.uploaded_by for e in ev_rows])
    user_ids.extend([n.author_id for n in note_rows])
    user_ids.extend([r.generated_by for r in report_rows])
    names = _profile_lookup(db, user_ids)

    verified_cnt = sum(1 for e in ev_rows if e.integrity_status == "verified")
    mismatch_cnt = sum(1 for e in ev_rows if e.integrity_status == "mismatch")

    timeline_items = [
        ReconstructedTimelineEventOut(**item)
        for item in (case.reconstructed_timeline or [])
        if isinstance(item, dict)
    ]

    base = to_forensic_case_out(
        case,
        incident=incident,
        names=names,
        evidence_stats=(len(ev_rows), verified_cnt, mismatch_cnt),
    )
    return ForensicCaseDetailOut(
        **base.model_dump(),
        findings=case.findings,
        limitations=case.limitations,
        recommendations=case.recommendations,
        reconstructed_timeline=timeline_items,
        evidence_files=[to_evidence_out(e, names) for e in ev_rows],
        notes=[
            ForensicNoteOut(
                id=n.id,
                incident_id=n.incident_id,
                forensic_case_id=n.forensic_case_id,
                author_id=n.author_id,
                author_name=names.get(n.author_id) if n.author_id else "Examiner",
                content=n.content,
                is_pinned=n.is_pinned,
                created_at=n.created_at,
            )
            for n in note_rows
        ],
        reports=[
            ReportRecordOut(
                id=r.id,
                organization_id=r.organization_id,
                forensic_case_id=r.forensic_case_id,
                incident_id=r.incident_id,
                title=r.title,
                report_type=r.report_type,
                storage_bucket=r.storage_bucket,
                storage_path=r.storage_path,
                generated_by=r.generated_by,
                generated_by_name=(
                    names.get(r.generated_by) if r.generated_by else "SOC Analyst"
                ),
                status=r.status,
                created_at=r.created_at,
                download_endpoint=f"/api/v1/forensics/reports/{r.id}/download",
                academic_disclaimer=ACADEMIC_PROTOTYPE_DISCLAIMER,
            )
            for r in report_rows
        ],
    )

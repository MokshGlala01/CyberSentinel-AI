"""ReportLab forensic PDF report generator with evidence, hashes, custody, and disclaimer."""

import io
from datetime import datetime, timezone
from typing import List
from uuid import UUID
from xml.sax.saxutils import escape

from fastapi import HTTPException, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.organization import Organization, Profile
from app.models.soc import (
    ChainOfCustody,
    EvidenceFile,
    ForensicCase,
    Incident,
    InvestigationNote,
    ReportRecord,
)
from app.schemas.forensics import ReportRecordOut
from app.services.audit_service import record_audit_event
from app.services.evidence_storage import (
    generate_randomized_storage_path,
    read_private_bytes,
    upload_private_bytes,
)
from app.services.forensic_service import (
    ACADEMIC_PROTOTYPE_DISCLAIMER,
    GENESIS_CUSTODY_HASH,
    _ensure_utc,
    _log_evidence_access,
    reconstruct_case_timeline,
)


def _render_pdf_bytes(
    *,
    organization_name: str,
    case: ForensicCase,
    incident: Incident | None,
    lead_examiner_name: str,
    evidence_files: List[EvidenceFile],
    custody_records: List[ChainOfCustody],
    notes: List[InvestigationNote],
    timeline_items: list,
    profile_names: dict[UUID, str],
) -> bytes:
    """Render a structured multi-section forensic report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"CyberSentinel AI Forensic Report - {case.case_number}",
        author="CyberSentinel AI Digital Forensics Module",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ForensicTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "ForensicH2",
        parent=styles["Heading2"],
        fontSize=11.5,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=12,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "ForensicBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#1E293B"),
    )
    mono_style = ParagraphStyle(
        "ForensicMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#0F172A"),
    )
    disclaimer_style = ParagraphStyle(
        "DisclaimerStyle",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#7C2D12"),
        backColor=colors.HexColor("#FEF3C7"),
        borderPadding=6,
    )

    story: list = []
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    story.append(
        Paragraph(
            f"CyberSentinel AI — Digital Forensics Report ({escape(case.case_number)})",
            title_style,
        )
    )
    story.append(
        Paragraph(
            f"<b>Organization:</b> {escape(organization_name)} &nbsp;|&nbsp; "
            f"<b>Status:</b> {escape(case.status.upper())} &nbsp;|&nbsp; "
            f"<b>Generated:</b> {escape(generated_at)}",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    # Academic prototype disclaimer box
    story.append(Paragraph(escape(ACADEMIC_PROTOTYPE_DISCLAIMER), disclaimer_style))
    story.append(Spacer(1, 10))

    # Case & Incident Summary
    story.append(Paragraph("1. Case &amp; Incident Summary", h2_style))
    story.append(
        Paragraph(
            f"<b>Forensic Case:</b> {escape(case.case_number)} — {escape(case.title)}<br/>"
            f"<b>Linked Incident:</b> {escape(incident.case_number if incident else 'N/A')} — "
            f"{escape(incident.title if incident else 'Unknown')}<br/>"
            f"<b>Lead Examiner:</b> {escape(lead_examiner_name)}<br/>"
            f"<b>Summary:</b> {escape(case.summary or 'No case summary recorded.')}",
            body_style,
        )
    )

    # Evidence Inventory & Hashes
    story.append(Paragraph("2. Evidence Inventory &amp; Cryptographic SHA-256 Hashes", h2_style))
    if not evidence_files:
        story.append(Paragraph("No evidence artifacts uploaded to this case.", body_style))
    else:
        ev_table_data = [
            [
                Paragraph("<b>ID / Filename</b>", body_style),
                Paragraph("<b>Category / MIME</b>", body_style),
                Paragraph("<b>Size</b>", body_style),
                Paragraph("<b>Status</b>", body_style),
                Paragraph("<b>SHA-256 Digest</b>", body_style),
            ]
        ]
        ev_id_to_name = {ev.id: (ev.original_filename or ev.file_name) for ev in evidence_files}
        for ev in evidence_files:
            ev_table_data.append(
                [
                    Paragraph(
                        f"{escape(ev.original_filename or ev.file_name)}<br/>"
                        f"<font size='7'>{escape(str(ev.id)[:8])}...</font>",
                        body_style,
                    ),
                    Paragraph(
                        f"{escape(ev.category)}<br/>{escape(ev.mime_type or 'unknown')}",
                        body_style,
                    ),
                    Paragraph(f"{ev.file_size_bytes} B", body_style),
                    Paragraph(escape(ev.integrity_status.upper()), body_style),
                    Paragraph(escape(ev.sha256_hash or "N/A"), mono_style),
                ]
            )
        ev_table = Table(
            ev_table_data,
            colWidths=[1.5 * inch, 1.3 * inch, 0.7 * inch, 0.8 * inch, 2.9 * inch],
            repeatRows=1,
        )
        ev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ev_table)

        # Chain of Custody History
        story.append(Paragraph("3. Chain of Custody History (Hash-Chained)", h2_style))
        if not custody_records:
            story.append(Paragraph("No chain-of-custody entries recorded.", body_style))
        else:
            coc_data = [
                [
                    Paragraph("<b>Timestamp (UTC)</b>", body_style),
                    Paragraph("<b>Evidence</b>", body_style),
                    Paragraph("<b>Actor / Action</b>", body_style),
                    Paragraph("<b>Prev -> Curr Hash</b>", body_style),
                    Paragraph("<b>Notes</b>", body_style),
                ]
            ]
            for c in custody_records:
                actor_label = (
                    profile_names.get(c.actor_id, str(c.actor_id)[:8])
                    if c.actor_id
                    else "System"
                )
                prev_short = (c.previous_hash or GENESIS_CUSTODY_HASH)[:12]
                curr_short = (c.current_hash or c.signature_hash or "")[:12]
                ts_str = _ensure_utc(c.recorded_at).strftime("%Y-%m-%d %H:%M:%S")
                ev_name = ev_id_to_name.get(
                    c.evidence_file_id, str(c.evidence_file_id)[:8]
                )
                coc_data.append(
                    [
                        Paragraph(escape(ts_str), mono_style),
                        Paragraph(escape(ev_name), body_style),
                        Paragraph(
                            f"{escape(actor_label)}<br/><b>{escape(c.action.upper())}</b>",
                            body_style,
                        ),
                        Paragraph(
                            f"{escape(prev_short)}... &rarr; {escape(curr_short)}...",
                            mono_style,
                        ),
                        Paragraph(escape((c.notes or "")[:140]), body_style),
                    ]
                )
            coc_table = Table(
                coc_data,
                colWidths=[1.15 * inch, 1.25 * inch, 1.15 * inch, 1.45 * inch, 2.2 * inch],
                repeatRows=1,
            )
            coc_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(coc_table)

    # Reconstructed Timeline
    story.append(Paragraph("4. Reconstructed Incident Timeline", h2_style))
    if not timeline_items:
        story.append(Paragraph("No timeline events reconstructed.", body_style))
    else:
        for item in timeline_items[:30]:
            story.append(
                Paragraph(
                    f"<font name='Courier' size='8'>[{escape(item.timestamp)}]</font> "
                    f"<b>{escape(item.source)} / {escape(item.event_type)}:</b> "
                    f"{escape(item.description)}",
                    body_style,
                )
            )

    # Findings, Limitations, Recommendations & Notes
    story.append(
        Paragraph(
            "5. Investigation Findings, Limitations &amp; Recommendations",
            h2_style,
        )
    )
    findings_text = escape(case.findings or "Pending final examiner findings.")
    limits_text = escape(case.limitations or ACADEMIC_PROTOTYPE_DISCLAIMER)
    recs_text = escape(
        case.recommendations
        or "Maintain hash verification and containment controls."
    )
    story.append(
        Paragraph(
            f"<b>Findings:</b> {findings_text}<br/><br/>"
            f"<b>Scope &amp; Limitations:</b> {limits_text}<br/><br/>"
            f"<b>Recommendations:</b> {recs_text}",
            body_style,
        )
    )

    if notes:
        story.append(Paragraph("6. Examiner Notes", h2_style))
        for n in notes[:20]:
            author = profile_names.get(n.author_id, "Examiner") if n.author_id else "Examiner"
            ts_str = _ensure_utc(n.created_at).strftime("%Y-%m-%d %H:%M:%S UTC")
            story.append(
                Paragraph(
                    f"<b>{escape(author)}</b> ({escape(ts_str)}): {escape(n.content)}",
                    body_style,
                )
            )

    doc.build(story)
    return buffer.getvalue()


def generate_forensic_pdf_report(
    db: Session,
    *,
    settings: Settings,
    organization_id: UUID,
    case_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> ReportRecordOut:
    """Compile case evidence, hashes, custody, timeline, and disclaimer into a PDF report."""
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

    org = db.scalar(select(Organization).where(Organization.id == organization_id))
    incident = db.scalar(select(Incident).where(Incident.id == case.incident_id))

    timeline_items = reconstruct_case_timeline(
        db,
        organization_id=organization_id,
        case_id=case.id,
        actor_id=None,
    )

    evidence_files = list(
        db.scalars(
            select(EvidenceFile)
            .where(
                EvidenceFile.organization_id == organization_id,
                (EvidenceFile.forensic_case_id == case.id)
                | (EvidenceFile.incident_id == case.incident_id),
            )
            .order_by(EvidenceFile.uploaded_at.asc())
        ).all()
    )
    custody_records = (
        list(
            db.scalars(
                select(ChainOfCustody)
                .where(
                    ChainOfCustody.organization_id == organization_id,
                    ChainOfCustody.evidence_file_id.in_([e.id for e in evidence_files]),
                )
                .order_by(ChainOfCustody.recorded_at.asc())
            ).all()
        )
        if evidence_files
        else []
    )
    notes = list(
        db.scalars(
            select(InvestigationNote)
            .where(
                InvestigationNote.organization_id == organization_id,
                (InvestigationNote.forensic_case_id == case.id)
                | (InvestigationNote.incident_id == case.incident_id),
            )
            .order_by(InvestigationNote.created_at.asc())
        ).all()
    )

    user_ids = [
        uid
        for uid in [
            case.lead_examiner_id,
            actor_id,
            *[c.actor_id for c in custody_records],
            *[n.author_id for n in notes],
        ]
        if uid is not None
    ]
    profiles = (
        db.scalars(select(Profile).where(Profile.id.in_(user_ids))).all()
        if user_ids
        else []
    )
    names = {p.id: (p.full_name or p.email) for p in profiles}
    lead_name = (
        names.get(case.lead_examiner_id, "SOC Examiner")
        if case.lead_examiner_id
        else "SOC Examiner"
    )

    pdf_bytes = _render_pdf_bytes(
        organization_name=org.name if org else "CyberSentinel Organization",
        case=case,
        incident=incident,
        lead_examiner_name=lead_name,
        evidence_files=evidence_files,
        custody_records=custody_records,
        notes=notes,
        timeline_items=timeline_items,
        profile_names=names,
    )

    storage_path = generate_randomized_storage_path(
        organization_id=organization_id,
        scope_folder="forensic-reports",
        scope_id=case.id,
        extension=".pdf",
    )
    upload_private_bytes(
        settings=settings,
        bucket="reports",
        scoped_path=storage_path,
        data=pdf_bytes,
        content_type="application/pdf",
    )

    report = ReportRecord(
        organization_id=organization_id,
        forensic_case_id=case.id,
        incident_id=case.incident_id,
        title=f"Forensic Investigation Report — {case.case_number}",
        report_type="forensic_investigation",
        storage_bucket="reports",
        storage_path=storage_path,
        generated_by=actor_id,
        status="ready",
    )
    db.add(report)

    for ev in evidence_files:
        _log_evidence_access(
            db,
            organization_id=organization_id,
            evidence_id=ev.id,
            actor_id=actor_id,
            access_type="report_included",
            ip_address=ip_address,
            details={"case_number": case.case_number},
        )

    if case.status in {"open", "in_analysis", "verified"}:
        case.status = "reported"
        db.add(case)

    db.commit()
    db.refresh(report)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="FORENSIC_REPORT_GENERATED",
        resource_type="forensic_case",
        resource_id=case.id,
        ip_address=ip_address,
        metadata={"report_id": str(report.id), "storage_path": storage_path},
    )

    return ReportRecordOut(
        id=report.id,
        organization_id=report.organization_id,
        forensic_case_id=report.forensic_case_id,
        incident_id=report.incident_id,
        title=report.title,
        report_type=report.report_type,
        storage_bucket=report.storage_bucket,
        storage_path=report.storage_path,
        generated_by=report.generated_by,
        generated_by_name=names.get(actor_id, "SOC Analyst"),
        status=report.status,
        created_at=report.created_at,
        download_endpoint=f"/api/v1/forensics/reports/{report.id}/download",
        academic_disclaimer=ACADEMIC_PROTOTYPE_DISCLAIMER,
    )


def download_forensic_report_bytes(
    db: Session,
    *,
    settings: Settings,
    organization_id: UUID,
    report_id: UUID,
) -> tuple[ReportRecord, bytes]:
    report = db.scalar(
        select(ReportRecord).where(
            ReportRecord.id == report_id,
            ReportRecord.organization_id == organization_id,
        )
    )
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Forensic report not found in active organization.",
        )

    data = read_private_bytes(
        settings=settings,
        bucket=report.storage_bucket,
        scoped_path=report.storage_path,
    )
    return report, data

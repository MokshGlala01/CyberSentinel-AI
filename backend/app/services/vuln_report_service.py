"""ReportLab Vulnerability Assessment PDF generator stored in private reports storage."""

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import List
from uuid import UUID, uuid4
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.organization import Organization
from app.models.soc import Asset, ReportRecord, ScanJob, VulnerabilityFinding
from app.schemas.phase9 import VulnerabilityReportPdfOut
from app.services.audit_service import record_audit_event
from app.services.evidence_storage import (
    generate_randomized_storage_path,
    issue_evidence_download_url,
    upload_private_bytes,
)


def _render_vuln_pdf_bytes(
    *,
    org_name: str,
    assets: List[Asset],
    scans: List[ScanJob],
    findings: List[tuple[VulnerabilityFinding, str | None]],
    generated_at: datetime,
) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"CyberSentinel AI Vulnerability Report - {org_name}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VulnTitle",
        parent=styles["Heading1"],
        fontSize=17,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "VulnH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=12,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "VulnBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1E293B"),
    )

    auth_count = sum(
        1 for a in assets if a.ownership_confirmed and a.authorization_confirmed
    )
    story = [
        Paragraph("CyberSentinel AI — Authorized Vulnerability Assessment Report", title_style),
        Paragraph(
            escape(
                f"Organization: {org_name} | UTC: {generated_at.strftime('%Y-%m-%d %H:%M:%S')} | "
                f"Findings Included: {len(findings)}"
            ),
            body_style,
        ),
        Spacer(1, 8),
        Paragraph(
            "Scope & Authorization Governance: Active inspections were "
            "restricted to administrator-authorized private/lab assets. No exploitation or "
            "unauthorized public-target scanning was performed.",
            body_style,
        ),
        Paragraph("1. Authorized Asset Scope & Recent Scan History", h2_style),
        Paragraph(
            escape(
                f"Total Assets: {len(assets)} | Authorized: {auth_count} | "
                f"Recorded Scans/Imports: {len(scans)}"
            ),
            body_style,
        ),
        Spacer(1, 6),
        Paragraph("2. Prioritized Vulnerability Findings & Remediations", h2_style),
    ]

    table_data = [["ID / CVE", "Asset", "Source", "Severity", "CVSS", "Status", "Remediation"]]
    for vuln, hostname in findings[:40]:
        table_data.append(
            [
                escape(vuln.cve_id[:20]),
                escape((hostname or "Unbound")[:18]),
                escape(vuln.discovered_by),
                escape(vuln.severity.upper()),
                f"{vuln.cvss_score:.1f}" if vuln.cvss_score is not None else "—",
                escape(vuln.status),
                escape((vuln.remediation or "Review service hardening")[:65]),
            ]
        )

    if len(table_data) == 1:
        table_data.append(["None", "—", "—", "INFO", "—", "clean", "No open findings recorded."])

    tbl = Table(
        table_data,
        colWidths=[
            1.05 * inch,
            0.95 * inch,
            0.75 * inch,
            0.65 * inch,
            0.45 * inch,
            0.7 * inch,
            2.75 * inch,
        ],
    )
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    story.append(tbl)
    doc.build(story)
    return buf.getvalue()


def generate_vulnerability_pdf_report(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    settings: Settings,
    ip_address: str | None = None,
) -> VulnerabilityReportPdfOut:
    """Build PDF vulnerability report, store in private reports vault, and issue signed URL."""
    org = db.scalar(select(Organization).where(Organization.id == organization_id))
    org_name = org.name if org else "Organization"

    assets = list(db.scalars(select(Asset).where(Asset.organization_id == organization_id)).all())
    scans = list(
        db.scalars(
            select(ScanJob)
            .where(ScanJob.organization_id == organization_id)
            .order_by(ScanJob.created_at.desc())
            .limit(25)
        ).all()
    )
    finding_rows = list(
        db.execute(
            select(VulnerabilityFinding, Asset.hostname)
            .outerjoin(Asset, VulnerabilityFinding.asset_id == Asset.id)
            .where(
                VulnerabilityFinding.organization_id == organization_id,
                VulnerabilityFinding.is_synthetic.is_(False),
            )
            .order_by(VulnerabilityFinding.discovered_at.desc())
        ).all()
    )

    now_utc = datetime.now(timezone.utc)
    pdf_bytes = _render_vuln_pdf_bytes(
        org_name=org_name,
        assets=assets,
        scans=scans,
        findings=finding_rows,
        generated_at=now_utc,
    )

    storage_path = generate_randomized_storage_path(
        organization_id=organization_id,
        scope_folder="vulnerability-reports",
        scope_id=uuid4(),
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
        title=f"Vulnerability Assessment Report ({now_utc.strftime('%Y-%m-%d %H:%M UTC')})",
        report_type="vulnerability_assessment",
        storage_bucket="reports",
        storage_path=storage_path,
        generated_by=actor_id,
        status="ready",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    raw_signed = issue_evidence_download_url(
        settings=settings,
        bucket="reports",
        scoped_path=storage_path,
        evidence_or_report_id=report.id,
        resource_kind="report",
    )
    signed_url = raw_signed.replace("/api/v1/forensics/reports/", "/api/v1/assessment/reports/")

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="VULNERABILITY_PDF_GENERATED",
        resource_type="report_record",
        resource_id=report.id,
        ip_address=ip_address,
        metadata={"findings_included": len(finding_rows), "storage_path": storage_path},
    )

    return VulnerabilityReportPdfOut(
        report_id=report.id,
        title=report.title,
        storage_path=report.storage_path,
        findings_included=len(finding_rows),
        signed_url=signed_url,
        created_at=report.created_at,
    )

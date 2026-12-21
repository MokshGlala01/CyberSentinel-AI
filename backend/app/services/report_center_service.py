"""Phase 10 Report Generation Center: ReportLab PDFs & CSV exports for all 7 types."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from uuid import UUID, uuid4

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.soc import (
    Alert,
    Asset,
    EvidenceFile,
    ForensicCase,
    Incident,
    MLPrediction,
    ReportRecord,
    SecurityEvent,
    VulnerabilityFinding,
)
from app.schemas.phase10 import ReportGenerateRequest, ReportPreviewOut, ReportRecordOut
from app.services.audit_service import record_audit_event
from app.services.evidence_storage import (
    create_expiring_download_token,
    generate_randomized_storage_path,
    upload_private_bytes,
)

REPORT_TITLES: Dict[str, str] = {
    "daily_security": "Daily Security Operations Report",
    "weekly_security": "Weekly Cybersecurity Posture Report",
    "incident_response": "Incident Response Summary Report",
    "forensic_investigation": "Digital Forensic Investigation Report",
    "vulnerability_assessment": "Vulnerability Assessment Report",
    "ml_evaluation": "Machine Learning Threat Detection Evaluation Report",
    "executive_posture": "Executive Cybersecurity Posture Summary",
}


def _load_ml_eval_snapshot(settings: Settings) -> Dict[str, Any]:
    eval_path = Path(settings.ML_EVALUATION_PATH)
    candidates = [
        eval_path,
        Path("../ml/evaluation/model_evaluation_report.json"),
        Path(__file__).resolve().parents[3] / "ml" / "evaluation" / "model_evaluation_report.json",
    ]
    for path in candidates:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return {}
    return {}


def _to_report_out(
    row: ReportRecord,
    *,
    signed_url: str | None = None,
    ttl: int | None = None,
) -> ReportRecordOut:
    return ReportRecordOut(
        id=row.id,
        organization_id=row.organization_id,
        report_code=row.report_code,
        title=row.title,
        report_type=row.report_type,
        format=row.format,
        status=row.status,
        is_synthetic=row.is_synthetic,
        storage_bucket=row.storage_bucket,
        storage_path=row.storage_path,
        generated_by=row.generated_by,
        summary_json=row.summary_json or {},
        signed_url=signed_url,
        expires_in_seconds=ttl,
        created_at=row.created_at,
    )


def _gather_report_data(
    db: Session,
    settings: Settings,
    *,
    organization_id: UUID,
    report_type: str,
    dataset_mode: str,
    analyst_label: str,
    title: str,
    report_code: str,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    is_synth = dataset_mode == "demo"
    window_days = 1 if report_type == "daily_security" else 7
    since = now - timedelta(days=window_days)

    events = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_synthetic.is_(is_synth),
        )
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(50)
    ).all()
    alerts = db.scalars(
        select(Alert)
        .where(Alert.organization_id == organization_id, Alert.is_synthetic.is_(is_synth))
        .order_by(Alert.detected_at.desc())
        .limit(30)
    ).all()
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.organization_id == organization_id,
            Incident.is_synthetic.is_(is_synth),
        )
        .order_by(Incident.created_at.desc())
        .limit(20)
    ).all()
    vulns = db.scalars(
        select(VulnerabilityFinding)
        .where(
            VulnerabilityFinding.organization_id == organization_id,
            VulnerabilityFinding.is_synthetic.is_(is_synth),
        )
        .order_by(VulnerabilityFinding.discovered_at.desc())
        .limit(30)
    ).all()
    assets = db.scalars(
        select(Asset).where(Asset.organization_id == organization_id).limit(30)
    ).all()
    cases = db.scalars(
        select(ForensicCase).where(ForensicCase.organization_id == organization_id).limit(15)
    ).all()
    evidence = db.scalars(
        select(EvidenceFile).where(EvidenceFile.organization_id == organization_id).limit(25)
    ).all()
    ml_preds = db.scalars(
        select(MLPrediction)
        .where(MLPrediction.organization_id == organization_id)
        .order_by(MLPrediction.predicted_at.desc())
        .limit(20)
    ).all()

    sev_counts: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings_rows: List[Dict[str, str]] = []
    evidence_refs: List[str] = [
        f"{ev.original_filename or ev.file_name} "
        f"(SHA-256: {(ev.sha256_hash or 'pending')[:16]}...)"
        for ev in evidence[:8]
    ]

    if report_type in {"daily_security", "weekly_security", "executive_posture"}:
        for a in alerts:
            sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
            findings_rows.append(
                {
                    "id": a.source,
                    "title": a.title,
                    "severity": a.severity.upper(),
                    "status": a.status.upper(),
                    "detail": f"Confidence {a.confidence_score:.2f}",
                }
            )
    elif report_type == "incident_response":
        for inc in incidents:
            sev_counts[inc.severity] = sev_counts.get(inc.severity, 0) + 1
            findings_rows.append(
                {
                    "id": inc.case_number,
                    "title": inc.title,
                    "severity": inc.severity.upper(),
                    "status": inc.status.upper(),
                    "detail": inc.summary or "See incident timeline.",
                }
            )
    elif report_type == "forensic_investigation":
        for c in cases:
            sev_counts["high"] += 1
            findings_rows.append(
                {
                    "id": c.case_number,
                    "title": c.title,
                    "severity": c.priority.upper(),
                    "status": c.status.upper(),
                    "detail": c.summary or "Forensic investigation case.",
                }
            )
    elif report_type == "vulnerability_assessment":
        for v in vulns:
            sev_counts[v.severity] = sev_counts.get(v.severity, 0) + 1
            findings_rows.append(
                {
                    "id": v.cve_id,
                    "title": v.title or v.cve_id,
                    "severity": v.severity.upper(),
                    "status": v.status.upper(),
                    "detail": (
                        f"CVSS {v.cvss_score if v.cvss_score is not None else 'N/A'} | "
                        f"{v.remediation or 'Review advisory.'}"
                    ),
                }
            )
    elif report_type == "ml_evaluation":
        snapshot = _load_ml_eval_snapshot(settings)
        models = snapshot.get("models") if isinstance(snapshot, dict) else {}
        if isinstance(models, dict) and models:
            for name, metrics in models.items():
                acc = metrics.get("accuracy")
                f1 = metrics.get("f1_score")
                auc = metrics.get("roc_auc")
                findings_rows.append(
                    {
                        "id": str(name),
                        "title": f"Model Evaluation ({metrics.get('dataset', 'UNSW-NB15')})",
                        "severity": "INFO",
                        "status": "EVALUATED",
                        "detail": f"Acc={acc}, F1={f1}, ROC-AUC={auc}",
                    }
                )
        for p in ml_preds:
            sev_counts["medium" if p.predicted_label != "normal" else "low"] += 1
            findings_rows.append(
                {
                    "id": str(p.id)[:8],
                    "title": f"Prediction: {p.predicted_label}",
                    "severity": "MEDIUM" if p.predicted_label != "normal" else "LOW",
                    "status": p.evaluation_status.upper(),
                    "detail": f"Prob={p.attack_probability}, Anomaly={p.anomaly_score}",
                }
            )

    if not findings_rows:
        findings_rows.append(
            {
                "id": "NO-RECORDS",
                "title": "No matching records in selected dataset mode",
                "severity": "INFO",
                "status": "CLEAR",
                "detail": "Ingest telemetry or run assessments to populate findings.",
            }
        )

    dataset_banner = (
        "SYNTHETIC DEMONSTRATION DATA (Not Live Production Telemetry)"
        if is_synth
        else "LIVE ORGANIZATION DATABASE TELEMETRY"
    )
    exec_summary = (
        f"This {REPORT_TITLES.get(report_type, report_type)} covers {len(events)} security events, "
        f"{len(alerts)} alerts, {len(incidents)} incidents, {len(vulns)} vulnerabilities, "
        f"{len(assets)} monitored assets, and {len(evidence)} hashed evidence artifacts. "
        f"Data classification: {dataset_banner}."
    )
    recommendations = [
        "Prioritize remediation of all CRITICAL and HIGH findings with owner tracking.",
        (
            "Confirm asset ownership and Administrator approval before any "
            "non-simulated check or containment action."
        ),
        "Verify SHA-256 evidence hashes and custody chain continuity during forensic reviews.",
        (
            "Review ML predictions alongside rule-based SIEM correlations; treat raw "
            "Wazuh/Snort logs missing flow features as Not Evaluated."
        ),
    ]
    limitations = (
        "Academic cybersecurity prototype. Automated reports reflect database records "
        "present at generation time and clearly distinguish synthetic demonstration data "
        "from live telemetry. Forensic outputs are tamper-evident but do not guarantee "
        "legal admissibility without accredited chain-of-custody procedures."
    )
    conclusion = (
        "Continue continuous monitoring, enforce least-privilege RBAC and human approval "
        "gates for defensive actions, and re-generate this report after patch verification "
        "or incident closure."
    )

    return {
        "report_code": report_code,
        "title": title,
        "report_type": report_type,
        "generated_at": now.isoformat(),
        "period_start": since.isoformat(),
        "period_end": now.isoformat(),
        "analyst": analyst_label,
        "dataset_banner": dataset_banner,
        "is_synthetic": is_synth,
        "executive_summary": exec_summary,
        "counts": {
            "events": len(events),
            "alerts": len(alerts),
            "incidents": len(incidents),
            "vulnerabilities": len(vulns),
            "assets": len(assets),
            "evidence": len(evidence),
            "ml_predictions": len(ml_preds),
        },
        "severity_counts": sev_counts,
        "findings": findings_rows,
        "evidence_references": evidence_refs or ["No evidence files attached for this scope."],
        "recommendations": recommendations,
        "limitations": limitations,
        "conclusion": conclusion,
    }


def _pdf_safe(value: object) -> str:
    """Escape XML/HTML markup before inserting untrusted strings into ReportLab Paragraphs."""
    return html.escape(str(value), quote=False)


def _sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection characters (=, +, -, @, tab, CR)."""
    text = str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return f"'{text}"
    return text


def _render_pdf(data: Dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CS_Title", parent=styles["Title"], textColor=colors.HexColor("#070B14"), fontSize=18
    )
    brand_style = ParagraphStyle(
        "CS_Brand",
        parent=styles["Normal"],
        textColor=colors.HexColor("#0077AA"),
        fontName="Helvetica-Bold",
        fontSize=9,
    )
    h2_style = ParagraphStyle(
        "CS_H2",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0D1424"),
        fontSize=12,
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle("CS_Body", parent=styles["Normal"], fontSize=9, leading=13)
    cell_style = ParagraphStyle("CS_Cell", parent=styles["Normal"], fontSize=7.5, leading=10)

    story: List[Any] = [
        Paragraph("CYBERSENTINEL AI — DETECT. INVESTIGATE. RESPOND. PROTECT.", brand_style),
        Paragraph(_pdf_safe(data["title"]), title_style),
        Spacer(1, 6),
        Paragraph(
            f"<b>Report ID:</b> {_pdf_safe(data['report_code'])} &nbsp;|&nbsp; "
            f"<b>Generated (UTC):</b> {_pdf_safe(data['generated_at'])}<br/>"
            f"<b>Analyst:</b> {_pdf_safe(data['analyst'])} &nbsp;|&nbsp; "
            f"<b>Data Mode:</b> {_pdf_safe(data['dataset_banner'])}",
            body_style,
        ),
        Spacer(1, 10),
        Paragraph("1. Executive Summary", h2_style),
        Paragraph(_pdf_safe(data["executive_summary"]), body_style),
        Paragraph("2. Severity Classification", h2_style),
    ]

    sev = data["severity_counts"]
    sev_table = Table(
        [
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            [
                str(sev.get("critical", 0)),
                str(sev.get("high", 0)),
                str(sev.get("medium", 0)),
                str(sev.get("low", 0)),
                str(sev.get("info", 0)),
            ],
        ],
        colWidths=[1.4 * inch] * 5,
    )
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0D1424")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_table)

    story.append(Paragraph("3. Findings", h2_style))
    table_rows = [["Ref / ID", "Finding", "Severity", "Status", "Details"]]
    for row in data["findings"][:25]:
        table_rows.append(
            [
                Paragraph(_pdf_safe(str(row["id"])[:28]), cell_style),
                Paragraph(_pdf_safe(str(row["title"])[:90]), cell_style),
                Paragraph(_pdf_safe(row["severity"]), cell_style),
                Paragraph(_pdf_safe(row["status"]), cell_style),
                Paragraph(_pdf_safe(str(row["detail"])[:130]), cell_style),
            ]
        )
    findings_table = Table(
        table_rows,
        colWidths=[1.1 * inch, 1.9 * inch, 0.8 * inch, 0.9 * inch, 2.5 * inch],
    )
    findings_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(findings_table)

    story.append(Paragraph("4. Evidence References", h2_style))
    for ref in data["evidence_references"]:
        story.append(Paragraph(f"• {_pdf_safe(ref)}", body_style))

    story.append(Paragraph("5. Recommendations", h2_style))
    for rec in data["recommendations"]:
        story.append(Paragraph(f"• {_pdf_safe(rec)}", body_style))

    story.append(Paragraph("6. Limitations", h2_style))
    story.append(Paragraph(_pdf_safe(data["limitations"]), body_style))

    story.append(Paragraph("7. Conclusion", h2_style))
    story.append(Paragraph(_pdf_safe(data["conclusion"]), body_style))

    doc.build(story)
    return buf.getvalue()


def _render_csv(data: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "report_code",
            "report_type",
            "dataset_mode",
            "ref_id",
            "title",
            "severity",
            "status",
            "detail",
        ]
    )
    mode = "demo" if data["is_synthetic"] else "live"
    for row in data["findings"]:
        writer.writerow(
            [
                _sanitize_csv_cell(data["report_code"]),
                _sanitize_csv_cell(data["report_type"]),
                _sanitize_csv_cell(mode),
                _sanitize_csv_cell(row["id"]),
                _sanitize_csv_cell(row["title"]),
                _sanitize_csv_cell(row["severity"]),
                _sanitize_csv_cell(row["status"]),
                _sanitize_csv_cell(row["detail"]),
            ]
        )
    return buf.getvalue().encode("utf-8")


def generate_report(
    db: Session,
    settings: Settings,
    *,
    organization_id: UUID,
    actor_id: UUID,
    analyst_label: str,
    payload: ReportGenerateRequest,
    ip_address: str | None = None,
) -> ReportRecordOut:
    now = datetime.now(timezone.utc)
    report_code = f"RPT-{payload.report_type[:3].upper()}-{now.strftime('%Y%m%d%H%M%S')}"
    title = (payload.title or REPORT_TITLES.get(payload.report_type, "Security Report")).strip()

    data = _gather_report_data(
        db,
        settings,
        organization_id=organization_id,
        report_type=payload.report_type,
        dataset_mode=payload.dataset_mode,
        analyst_label=analyst_label,
        title=title,
        report_code=report_code,
    )

    if payload.format == "csv":
        content = _render_csv(data)
        ext = "csv"
        content_type = "text/csv; charset=utf-8"
    else:
        content = _render_pdf(data)
        ext = "pdf"
        content_type = "application/pdf"

    report_id = uuid4()
    storage_path = generate_randomized_storage_path(
        organization_id=organization_id,
        scope_folder="report_center",
        scope_id=report_id,
        extension=ext,
    )
    upload_private_bytes(
        settings=settings,
        bucket="reports",
        scoped_path=storage_path,
        data=content,
        content_type=content_type,
    )

    rec = ReportRecord(
        id=report_id,
        organization_id=organization_id,
        forensic_case_id=payload.forensic_case_id,
        incident_id=payload.incident_id,
        title=title,
        report_type=payload.report_type,
        report_code=report_code,
        format=payload.format,
        is_synthetic=(payload.dataset_mode == "demo"),
        summary_json=data,
        storage_bucket="reports",
        storage_path=storage_path,
        generated_by=actor_id,
        status="ready",
        period_start=now - timedelta(days=1 if payload.report_type == "daily_security" else 7),
        period_end=now,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    token = create_expiring_download_token(
        settings=settings,
        bucket="reports",
        scoped_path=storage_path,
        expires_in_seconds=settings.SIGNED_URL_TTL_SECONDS,
    )
    signed_url = f"{settings.API_V1_PREFIX}/reports/{rec.id}/download?token={token}"

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="REPORT_GENERATED",
        resource_type="report",
        resource_id=rec.id,
        ip_address=ip_address,
        metadata={
            "report_code": report_code,
            "report_type": payload.report_type,
            "format": payload.format,
            "is_synthetic": rec.is_synthetic,
        },
    )
    return _to_report_out(rec, signed_url=signed_url, ttl=settings.SIGNED_URL_TTL_SECONDS)


def build_report_preview(rec: ReportRecord) -> ReportPreviewOut:
    data = rec.summary_json or {}
    sections: List[Dict[str, Any]] = [
        {"heading": "Executive Summary", "body": data.get("executive_summary", "N/A")},
        {"heading": "Severity Counts", "body": json.dumps(data.get("severity_counts", {}))},
        {"heading": "Findings Count", "body": str(len(data.get("findings", [])))},
        {"heading": "Recommendations", "body": "; ".join(data.get("recommendations", []))},
        {"heading": "Limitations", "body": data.get("limitations", "N/A")},
        {"heading": "Conclusion", "body": data.get("conclusion", "N/A")},
    ]
    return ReportPreviewOut(report=_to_report_out(rec), sections=sections)

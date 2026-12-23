"""Idempotent organization-scoped synthetic dataset seeding and safe reset service.

Safety guarantees:
- Every seeded row is strictly scoped to ``organization_id`` and flagged
  ``is_synthetic = True``.
- Uses exclusively RFC 5737 reserved documentation IP ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) and fictional ``demo-*`` hostnames.
- Deterministic UUIDv5 primary keys make repeated seed calls 100% idempotent
  without duplicating records across runs or colliding across organizations.
- ``reset_organization_demo_dataset`` removes ONLY ``is_synthetic = True`` rows
  belonging to the specified organization and NEVER touches live records or
  immutable ``audit_logs`` (enforced by ``trg_audit_logs_immutable``).
"""

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Dict
from uuid import NAMESPACE_URL, UUID, uuid5

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.soc import (
    Agent,
    Alert,
    Asset,
    AuditLog,
    AutomationExecution,
    AutomationWorkflow,
    ChainOfCustody,
    EvidenceFile,
    EvidenceHash,
    ForensicCase,
    Incident,
    IncidentAlert,
    IncidentTimeline,
    InvestigationNote,
    MLModel,
    MLPrediction,
    Notification,
    ReportRecord,
    ScanJob,
    SecurityEvent,
    ThreatIndicator,
    VulnerabilityFinding,
)
from app.services.audit_service import record_audit_event
from app.services.event_service import generate_synthetic_dataset

_BASE_TIME = datetime(2026, 12, 15, 16, 0, 0, tzinfo=timezone.utc)


def _demo_uuid(organization_id: UUID, kind: str, idx: int) -> UUID:
    return uuid5(NAMESPACE_URL, f"cybersentinel-demo:{organization_id}:{kind}:{idx}")


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _count_where(db: Session, model: type, organization_id: UUID, is_synthetic: bool) -> int:
    return int(
        db.scalar(
            select(func.count(model.id)).where(  # type: ignore[attr-defined]
                model.organization_id == organization_id,  # type: ignore[attr-defined]
                model.is_synthetic.is_(is_synthetic),  # type: ignore[attr-defined]
            )
        )
        or 0
    )


def get_demo_dataset_status(db: Session, *, organization_id: UUID) -> Dict[str, object]:
    """Return actual DB counts comparing synthetic vs. live rows per module."""
    tables = [
        ("security_events", SecurityEvent),
        ("alerts", Alert),
        ("incidents", Incident),
        ("assets", Asset),
        ("agents", Agent),
        ("forensic_cases", ForensicCase),
        ("evidence_files", EvidenceFile),
        ("threat_indicators", ThreatIndicator),
        ("vulnerability_findings", VulnerabilityFinding),
        ("scan_jobs", ScanJob),
        ("ml_predictions", MLPrediction),
        ("automation_executions", AutomationExecution),
        ("notifications", Notification),
        ("audit_logs", AuditLog),
        ("report_records", ReportRecord),
    ]
    synthetic_counts = {
        name: _count_where(db, model, organization_id, True) for name, model in tables
    }
    live_counts = {
        name: _count_where(db, model, organization_id, False) for name, model in tables
    }
    return {
        "organization_id": str(organization_id),
        "has_synthetic_data": any(v > 0 for v in synthetic_counts.values()),
        "synthetic_total": sum(synthetic_counts.values()),
        "live_total": sum(live_counts.values()),
        "synthetic_counts": synthetic_counts,
        "live_counts": live_counts,
        "reserved_ip_ranges": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
    }


def seed_organization_demo_dataset(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> Dict[str, object]:
    """Idempotently seed a full synthetic cybersecurity dataset for one organization."""
    inserted: Dict[str, int] = {}

    # 1. 220 Synthetic Security Events (reuses Phase 4 RFC 5737 generator)
    evt_res = generate_synthetic_dataset(db, organization_id=organization_id, count=220)
    inserted["security_events"] = evt_res.inserted_count
    event_ids = list(
        db.scalars(
            select(SecurityEvent.id)
            .where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.is_synthetic.is_(True),
            )
            .order_by(SecurityEvent.occurred_at.desc())
            .limit(220)
        ).all()
    )

    # 2. 10 Monitored Endpoints (Assets)
    asset_specs = [
        ("demo-auth-01", "192.0.2.10", "Ubuntu 24.04 LTS", "server", "critical", "active"),
        ("demo-edge-fw-02", "203.0.113.2", "Linux Hardened", "firewall", "critical", "active"),
        ("demo-db-replica-03", "198.51.100.28", "Debian 12", "server", "critical", "active"),
        (
            "demo-win-ws-019",
            "192.0.2.42",
            "Windows 11 Enterprise",
            "workstation",
            "medium",
            "isolated",
        ),
        ("demo-portal-staging", "198.51.100.14", "Ubuntu 22.04 LTS", "web_app", "high", "active"),
        ("demo-k8s-node-04", "203.0.113.19", "ContainerOS", "container", "high", "active"),
        ("demo-app-api-05", "192.0.2.55", "Alpine Linux", "container", "high", "active"),
        ("demo-fin-ws-021", "198.51.100.61", "Windows 11 Pro", "workstation", "medium", "active"),
        ("demo-cloud-gw-09", "203.0.113.88", "AWS Linux", "cloud", "high", "active"),
        ("demo-mail-gw-10", "192.0.2.91", "Ubuntu 22.04 LTS", "server", "medium", "active"),
    ]
    asset_ids = []
    count_assets = 0
    for i, (host, ip, os_fam, a_type, crit, st) in enumerate(asset_specs):
        aid = _demo_uuid(organization_id, "asset", i)
        asset_ids.append(aid)
        if db.get(Asset, aid) is None:
            db.add(
                Asset(
                    id=aid,
                    organization_id=organization_id,
                    hostname=host,
                    ip_address=ip,
                    os_family=os_fam,
                    asset_type=a_type,
                    criticality=crit,
                    status=st,
                    ownership_confirmed=True,
                    authorization_confirmed=True,
                    authorized_by=actor_id,
                    authorized_at=_BASE_TIME - timedelta(days=5),
                    authorization_notes="Synthetic documentation lab asset (RFC 5737).",
                    is_synthetic=True,
                    created_at=_BASE_TIME - timedelta(days=10 - (i % 5)),
                )
            )
            count_assets += 1
    db.flush()
    inserted["assets"] = count_assets

    # 3. 6 Sensor Agents linked to synthetic assets
    agent_specs = [
        ("demo-wazuh-01", "wazuh", "DEMO-WZ-001", "4.9.0", "online"),
        ("demo-wazuh-02", "wazuh", "DEMO-WZ-002", "4.9.0", "online"),
        ("demo-wazuh-03", "wazuh", "DEMO-WZ-003", "4.8.2", "warning"),
        ("demo-snort-edge", "snort", "DEMO-SN-001", "3.1.8", "online"),
        ("demo-snort-dmz", "snort", "DEMO-SN-002", "3.1.8", "online"),
        ("demo-custom-collector", "custom", "DEMO-CC-001", "1.2.0", "offline"),
    ]
    count_agents = 0
    for i, (name, a_type, ext_id, ver, st) in enumerate(agent_specs):
        agid = _demo_uuid(organization_id, "agent", i)
        if db.get(Agent, agid) is None:
            db.add(
                Agent(
                    id=agid,
                    organization_id=organization_id,
                    asset_id=asset_ids[i % len(asset_ids)],
                    agent_name=name,
                    agent_type=a_type,
                    external_agent_id=f"{ext_id}-{str(organization_id)[:6]}",
                    version=ver,
                    status=st,
                    last_heartbeat_at=_BASE_TIME - timedelta(minutes=i * 7),
                    metadata_json={"synthetic": True},
                    is_synthetic=True,
                )
            )
            count_agents += 1
    db.flush()
    inserted["agents"] = count_agents

    # 4. 30 Security Alerts
    alert_categories = [
        ("suspicious_authentication", "linux_auth", "Multiple Failed SSH Logins"),
        ("file_integrity", "wazuh", "Unexpected System Binary Checksum Change"),
        ("repeated_source_activity", "snort", "High-Rate Port Sweep Signature"),
        ("malware_indicator", "wazuh", "Suspicious Persistence Script Detected"),
        ("network_anomaly", "snort", "Unusual Outbound Beaconing Pattern"),
        ("vulnerability_exploit", "owasp_zap", "SQL Injection Probe on Staging Endpoint"),
    ]
    severities = ["critical", "high", "medium", "low", "info"]
    alert_statuses = ["new", "triaged", "escalated", "resolved", "false_positive"]
    alert_ids = []
    count_alerts = 0
    for i in range(30):
        al_id = _demo_uuid(organization_id, "alert", i)
        alert_ids.append(al_id)
        if db.get(Alert, al_id) is None:
            cat, src, title_base = alert_categories[i % len(alert_categories)]
            sev = severities[i % len(severities)]
            st = alert_statuses[i % len(alert_statuses)]
            evt_id = event_ids[i % len(event_ids)] if event_ids else None
            db.add(
                Alert(
                    id=al_id,
                    organization_id=organization_id,
                    asset_id=asset_ids[i % len(asset_ids)],
                    event_id=evt_id,
                    source=src,
                    alert_category=cat,
                    title=f"[SYNTHETIC] {title_base} #{i + 1:02d}",
                    description=(
                        "Synthetic demonstration alert referencing RFC 5737 test telemetry "
                        "(not a live attack)."
                    ),
                    severity=sev,
                    status=st,
                    confidence_score=round(0.62 + (i % 7) * 0.05, 2),
                    ml_anomaly_score=round(0.45 + (i % 10) * 0.05, 2),
                    rule_version=1 + (i % 2),
                    dedup_key=f"demo-alert-{organization_id}-{i + 1:02d}",
                    linked_event_ids=[str(evt_id)] if evt_id else [],
                    is_false_positive=(st == "false_positive"),
                    false_positive_reason=(
                        "Benign synthetic scheduled test pattern."
                        if st == "false_positive"
                        else None
                    ),
                    is_synthetic=True,
                    detected_at=_BASE_TIME - timedelta(hours=i * 2),
                )
            )
            count_alerts += 1
    db.flush()
    inserted["alerts"] = count_alerts

    # 5. 12 Security Incidents across all 6 lifecycle stages + timelines & notes
    inc_stages = [
        "new",
        "triaged",
        "investigating",
        "containment_proposed",
        "resolved",
        "closed",
    ]
    inc_sevs = ["critical", "high", "medium", "low"]
    inc_ids = []
    count_incidents = 0
    for i in range(12):
        iid = _demo_uuid(organization_id, "incident", i)
        inc_ids.append(iid)
        if db.get(Incident, iid) is None:
            stage = inc_stages[i % len(inc_stages)]
            sev = inc_sevs[i % len(inc_sevs)]
            case_no = f"DEMO-INC-{i + 1:03d}"
            created_at = _BASE_TIME - timedelta(hours=i * 6 + 3)
            resolved_at = (
                created_at + timedelta(hours=4)
                if stage in {"resolved", "closed"}
                else None
            )
            closed_at = created_at + timedelta(hours=6) if stage == "closed" else None
            db.add(
                Incident(
                    id=iid,
                    organization_id=organization_id,
                    case_number=case_no,
                    title=f"[SYNTHETIC] Correlated Threat Scenario #{i + 1:02d}",
                    summary=(
                        "Demonstration incident scenario using fictional hosts and RFC 5737 "
                        "documentation IPs. Not a real security breach."
                    ),
                    severity=sev,
                    status=stage,
                    assigned_to=actor_id,
                    created_by=actor_id,
                    source_alert_id=alert_ids[i],
                    resolution_summary=(
                        "Simulated containment verified in demo lab."
                        if resolved_at
                        else None
                    ),
                    root_cause=(
                        "Simulated weak SSH password test scenario."
                        if resolved_at
                        else None
                    ),
                    lessons_learned=(
                        "Demo recommendation: enforce key-only SSH & MFA."
                        if resolved_at
                        else None
                    ),
                    evidence_refs=[],
                    is_synthetic=True,
                    resolved_at=resolved_at,
                    closed_at=closed_at,
                    created_at=created_at,
                    updated_at=closed_at or resolved_at or created_at,
                )
            )
            db.flush()
            db.add(
                IncidentAlert(
                    id=_demo_uuid(organization_id, "inc_alert", i),
                    organization_id=organization_id,
                    incident_id=iid,
                    alert_id=alert_ids[i],
                    linked_by=actor_id,
                )
            )
            db.add(
                IncidentTimeline(
                    id=_demo_uuid(organization_id, "inc_tl_create", i),
                    organization_id=organization_id,
                    incident_id=iid,
                    actor_id=actor_id,
                    event_type="incident_created",
                    description=f"[DEMO] Case {case_no} opened for synthetic triage.",
                    metadata_json={"synthetic": True, "stage": "new"},
                    occurred_at=created_at,
                )
            )
            db.add(
                IncidentTimeline(
                    id=_demo_uuid(organization_id, "inc_tl_stage", i),
                    organization_id=organization_id,
                    incident_id=iid,
                    actor_id=actor_id,
                    event_type="status_changed",
                    description=f"[DEMO] Transitioned case to '{stage}'.",
                    metadata_json={"synthetic": True, "stage": stage},
                    occurred_at=created_at + timedelta(minutes=35),
                )
            )
            db.add(
                InvestigationNote(
                    id=_demo_uuid(organization_id, "inc_note", i),
                    organization_id=organization_id,
                    incident_id=iid,
                    author_id=actor_id,
                    content=(
                        f"[DEMO NOTE] Synthetic analyst review for {case_no}. "
                        "Containment remains simulated only."
                    ),
                    is_pinned=(i < 2),
                )
            )
            count_incidents += 1
    db.flush()
    inserted["incidents"] = count_incidents

    # 6. 8 Forensic Investigation Cases
    fc_statuses = ["open", "in_analysis", "verified", "reported", "closed"]
    fc_ids = []
    count_fc = 0
    for i in range(8):
        fid = _demo_uuid(organization_id, "forensic_case", i)
        fc_ids.append(fid)
        if db.get(ForensicCase, fid) is None:
            db.add(
                ForensicCase(
                    id=fid,
                    organization_id=organization_id,
                    incident_id=inc_ids[i],
                    case_number=f"DEMO-FOR-{i + 1:03d}",
                    title=f"[SYNTHETIC] Digital Forensic Examination #{i + 1:02d}",
                    summary="Academic demonstration forensic case linked to synthetic incident.",
                    priority=inc_sevs[i % len(inc_sevs)],
                    status=fc_statuses[i % len(fc_statuses)],
                    lead_examiner_id=actor_id,
                    created_by=actor_id,
                    findings="Synthetic timeline and SHA-256 artifact digests match baseline.",
                    limitations=(
                        "Academic prototype providing tamper-evident records; "
                        "does not guarantee legal admissibility."
                    ),
                    recommendations="Rotate lab credentials and validate audit log retention.",
                    reconstructed_timeline=[
                        {
                            "timestamp": (_BASE_TIME - timedelta(hours=i * 5)).isoformat(),
                            "event": f"[DEMO] Synthetic artifact captured for case #{i + 1:02d}",
                        }
                    ],
                    is_synthetic=True,
                    created_at=_BASE_TIME - timedelta(hours=i * 5),
                )
            )
            count_fc += 1
    db.flush()
    inserted["forensic_cases"] = count_fc

    # 7. 15 Synthetic Evidence Records + SHA-256 Hashes + Chain of Custody
    ev_types = [
        ("log_bundle", "application/json", "auth_export"),
        ("pcap", "application/vnd.tcpdump.pcap", "network_capture"),
        ("document", "text/plain", "host_artifact"),
        ("zap_report", "application/json", "scan_report"),
        ("telemetry", "text/csv", "endpoint_telemetry"),
    ]
    count_ev = 0
    for i in range(15):
        eid = _demo_uuid(organization_id, "evidence", i)
        if db.get(EvidenceFile, eid) is None:
            art_type, mime, cat = ev_types[i % len(ev_types)]
            digest = _sha256_hex(f"cybersentinel-demo-evidence:{organization_id}:{i}")
            prev_hash = _sha256_hex(f"genesis:{organization_id}:{i}")
            curr_hash = _sha256_hex(f"{prev_hash}|collected|{digest}")
            fc_id = fc_ids[i % len(fc_ids)]
            inc_id = inc_ids[i % len(inc_ids)]
            ext = "pcap" if art_type == "pcap" else "json" if "json" in mime else "txt"
            fname = f"demo_artifact_{i + 1:02d}.{ext}"
            db.add(
                EvidenceFile(
                    id=eid,
                    organization_id=organization_id,
                    incident_id=inc_id,
                    forensic_case_id=fc_id,
                    file_name=fname,
                    original_filename=fname,
                    artifact_type=art_type,
                    category=cat,
                    storage_bucket="evidence",
                    storage_path=f"synthetic-demo/{organization_id}/{fname}",
                    mime_type=mime,
                    file_size_bytes=4096 + i * 1024,
                    sha256_hash=digest,
                    integrity_status="mismatch" if i == 14 else "verified",
                    metadata_json={"synthetic": True, "rfc5737_demo": True},
                    last_verified_at=_BASE_TIME - timedelta(hours=i),
                    is_synthetic=True,
                    uploaded_by=actor_id,
                    uploaded_at=_BASE_TIME - timedelta(hours=i + 2),
                )
            )
            db.flush()
            db.add(
                EvidenceHash(
                    id=_demo_uuid(organization_id, "ev_hash", i),
                    organization_id=organization_id,
                    evidence_file_id=eid,
                    algorithm="sha256",
                    digest=digest,
                    verified=(i != 14),
                )
            )
            db.add(
                ChainOfCustody(
                    id=_demo_uuid(organization_id, "custody", i),
                    organization_id=organization_id,
                    evidence_file_id=eid,
                    actor_id=actor_id,
                    action="collected",
                    notes="[DEMO] Synthetic chain-of-custody initialization record.",
                    signature_hash=curr_hash,
                    previous_hash=prev_hash,
                    current_hash=curr_hash,
                    metadata_json={"synthetic": True},
                )
            )
            count_ev += 1
    db.flush()
    inserted["evidence_files"] = count_ev

    # 8. 20 Threat Intelligence Indicators
    mitre_pairs = [
        ("Credential Access", "T1110"),
        ("Initial Access", "T1190"),
        ("Command and Control", "T1071"),
        ("Discovery", "T1046"),
        ("Persistence", "T1053"),
    ]
    count_cti = 0
    for i in range(20):
        tid = _demo_uuid(organization_id, "ioc", i)
        if db.get(ThreatIndicator, tid) is None:
            tactic, tech = mitre_pairs[i % len(mitre_pairs)]
            if i < 10:
                ioc_type = "ipv4"
                ioc_val = f"192.0.2.{100 + i}"
            elif i < 15:
                ioc_type = "domain"
                ioc_val = f"demo-indicator-{i + 1:02d}.example.test"
            else:
                ioc_type = "sha256"
                ioc_val = _sha256_hex(f"demo-ioc-hash:{i}")
            db.add(
                ThreatIndicator(
                    id=tid,
                    organization_id=organization_id,
                    indicator_value=ioc_val,
                    indicator_type=ioc_type,
                    category="synthetic_demo_ioc",
                    confidence=60 + (i % 8) * 5,
                    threat_actor=f"DEMO-ACTOR-{(i % 4) + 1}",
                    source="synthetic_demo_feed",
                    mitre_tactic=tactic,
                    mitre_technique=tech,
                    summary="Synthetic RFC 5737 / .example.test indicator for offline UI demos.",
                    enrichment_data={"synthetic": True},
                    is_active=True,
                    is_synthetic=True,
                    last_checked_at=_BASE_TIME - timedelta(hours=i),
                )
            )
            count_cti += 1
    db.flush()
    inserted["threat_indicators"] = count_cti

    # 9. 2 Synthetic Scan Jobs + 25 Vulnerability Findings
    scan_ids = []
    for i, tool in enumerate(("nmap", "owasp_zap")):
        sid = _demo_uuid(organization_id, "scan", i)
        scan_ids.append(sid)
        if db.get(ScanJob, sid) is None:
            db.add(
                ScanJob(
                    id=sid,
                    organization_id=organization_id,
                    asset_id=asset_ids[i],
                    tool=tool,
                    target="192.0.2.10" if tool == "nmap" else "https://demo-portal.example.test",
                    profile="synthetic-baseline",
                    status="completed",
                    authorization_status="approved",
                    initiated_by=actor_id,
                    approved_by=actor_id,
                    approved_at=_BASE_TIME - timedelta(days=2),
                    approval_notes="Synthetic documentation scan record.",
                    findings_count=12 + i,
                    findings_summary={"synthetic": True},
                    is_synthetic=True,
                    started_at=_BASE_TIME - timedelta(days=2),
                    completed_at=_BASE_TIME - timedelta(days=2) + timedelta(minutes=12),
                )
            )
    db.flush()

    vuln_packages = [
        "openssh-server",
        "openssl",
        "nginx",
        "kernel-linux",
        "postgresql-client",
    ]
    vuln_statuses = ["open", "patching", "mitigated", "accepted_risk"]
    count_vulns = 0
    for i in range(25):
        vid = _demo_uuid(organization_id, "vuln", i)
        if db.get(VulnerabilityFinding, vid) is None:
            sev = severities[i % len(severities)]
            score_map = {"critical": 9.4, "high": 7.8, "medium": 5.6, "low": 3.1, "info": 1.2}
            db.add(
                VulnerabilityFinding(
                    id=vid,
                    organization_id=organization_id,
                    asset_id=asset_ids[i % len(asset_ids)],
                    scan_job_id=scan_ids[i % len(scan_ids)],
                    cve_id=f"CVE-2025-9{i:03d}",
                    title=f"[SYNTHETIC] Demo Vulnerability Finding #{i + 1:02d}",
                    description="Synthetic placeholder CVE finding for dashboard demonstration.",
                    remediation="Demo remediation: apply vendor security patch in lab.",
                    port=443 if i % 2 == 0 else 22,
                    service_name="https" if i % 2 == 0 else "ssh",
                    package_name=vuln_packages[i % len(vuln_packages)],
                    cvss_score=score_map[sev],
                    severity=sev,
                    status=vuln_statuses[i % len(vuln_statuses)],
                    discovered_by="nmap" if i % 2 == 0 else "owasp_zap",
                    is_synthetic=True,
                    discovered_at=_BASE_TIME - timedelta(days=i % 7),
                )
            )
            count_vulns += 1
    db.flush()
    inserted["vulnerability_findings"] = count_vulns

    # 10. 1 Synthetic ML Model + 12 ML Prediction Records
    model_id = _demo_uuid(organization_id, "ml_model", 0)
    if db.get(MLModel, model_id) is None:
        db.add(
            MLModel(
                id=model_id,
                organization_id=organization_id,
                name="demo-isolation-forest",
                version="demo-1.0",
                algorithm="IsolationForest",
                model_type="anomaly_detection",
                dataset_name="UNSW-NB15 (Synthetic Preview)",
                artifact_path="synthetic://demo-model",
                metrics={"note": "Synthetic preview record — see Phase 8 evaluated metrics."},
                feature_schema=[],
                limitations="Synthetic preview entries; not real-time packet inference.",
                is_active=True,
                is_synthetic=True,
            )
        )
        db.flush()

    count_ml = 0
    for i in range(12):
        pid = _demo_uuid(organization_id, "ml_pred", i)
        if db.get(MLPrediction, pid) is None:
            score = round(0.28 + (i % 9) * 0.08, 2)
            is_anom = score >= 0.65
            db.add(
                MLPrediction(
                    id=pid,
                    organization_id=organization_id,
                    model_id=model_id,
                    event_id=event_ids[i % len(event_ids)] if event_ids else None,
                    model_version="demo-1.0",
                    prediction_type="both",
                    predicted_label="Suspicious" if is_anom else "Normal",
                    attack_probability=score,
                    anomaly_score=score,
                    is_anomaly=is_anom,
                    input_reference=f"synthetic-flow-{i + 1:03d}",
                    evaluation_status="evaluated",
                    feature_contributions={"sbytes": 0.41, "dur": 0.27, "dpkts": 0.19},
                    is_synthetic=True,
                    created_by=actor_id,
                    predicted_at=_BASE_TIME - timedelta(minutes=i * 25),
                )
            )
            count_ml += 1
    db.flush()
    inserted["ml_predictions"] = count_ml

    # 11. 2 Synthetic Automation Workflows + 8 Execution Records
    wf_ids = []
    wf_defs = [
        ("[DEMO] Critical Alert Notification", "alert.critical"),
        ("[DEMO] Daily Security Digest", "report.daily"),
    ]
    for i, (wname, trig) in enumerate(wf_defs):
        wid = _demo_uuid(organization_id, "wf", i)
        wf_ids.append(wid)
        if db.get(AutomationWorkflow, wid) is None:
            db.add(
                AutomationWorkflow(
                    id=wid,
                    organization_id=organization_id,
                    name=wname,
                    n8n_workflow_id=f"demo-wf-{i + 1}",
                    trigger_event=trig,
                    is_enabled=True,
                    is_synthetic=True,
                    config={"synthetic": True, "simulated_only": True},
                    last_run_at=_BASE_TIME - timedelta(hours=i + 1),
                    created_by=actor_id,
                )
            )
    db.flush()

    channels = ["n8n_webhook", "smtp", "in_app"]
    count_exec = 0
    for i in range(8):
        xid = _demo_uuid(organization_id, "auto_exec", i)
        if db.get(AutomationExecution, xid) is None:
            db.add(
                AutomationExecution(
                    id=xid,
                    organization_id=organization_id,
                    workflow_id=wf_ids[i % len(wf_ids)],
                    workflow_name=wf_defs[i % len(wf_defs)][0],
                    event_type=wf_defs[i % len(wf_defs)][1],
                    idempotency_key=f"demo-exec-{organization_id}-{i + 1:02d}",
                    channel=channels[i % len(channels)],
                    status="failed" if i == 7 else "delivered",
                    signature_verified=True,
                    retry_count=1 if i == 7 else 0,
                    http_status=503 if i == 7 else 200,
                    payload_summary={"synthetic": True, "sequence": i + 1},
                    error_message="Simulated delivery failure preview." if i == 7 else None,
                    is_synthetic=True,
                    executed_by=actor_id,
                    delivered_at=None if i == 7 else _BASE_TIME - timedelta(hours=i),
                )
            )
            count_exec += 1
    db.flush()
    inserted["automation_executions"] = count_exec

    # 12. 8 Synthetic Notifications
    count_notif = 0
    for i in range(8):
        nid = _demo_uuid(organization_id, "notif", i)
        if db.get(Notification, nid) is None:
            db.add(
                Notification(
                    id=nid,
                    organization_id=organization_id,
                    recipient_id=None,
                    title=f"[DEMO] Synthetic SOC Notice #{i + 1:02d}",
                    message="Isolated synthetic demonstration notification (not a live alert).",
                    severity=severities[i % len(severities)],
                    link_path="/dashboard/incidents" if i % 2 == 0 else "/dashboard/alerts",
                    is_read=(i >= 5),
                    is_synthetic=True,
                    created_at=_BASE_TIME - timedelta(minutes=i * 40),
                )
            )
            count_notif += 1
    db.flush()
    inserted["notifications"] = count_notif

    # 13. 6 Clearly-Identified Synthetic Audit Activity Records (immutable!)
    count_audit = 0
    demo_actions = [
        ("DEMO_ALERT_CORRELATED", "alert"),
        ("DEMO_INCIDENT_TRIAGED", "incident"),
        ("DEMO_PLAYBOOK_SIMULATED", "playbook_execution"),
        ("DEMO_EVIDENCE_HASHED", "evidence_file"),
        ("DEMO_SCAN_IMPORTED", "scan_job"),
        ("DEMO_REPORT_PREVIEWED", "report_record"),
    ]
    for i, (act, rtype) in enumerate(demo_actions):
        au_id = _demo_uuid(organization_id, "audit", i)
        if db.get(AuditLog, au_id) is None:
            db.add(
                AuditLog(
                    id=au_id,
                    organization_id=organization_id,
                    actor_id=actor_id,
                    action=act,
                    resource_type=rtype,
                    outcome="allowed",
                    is_synthetic=True,
                    ip_address="192.0.2.1",
                    metadata_json={
                        "synthetic_demo": True,
                        "notice": "Demonstration audit activity (not live security activity).",
                    },
                    created_at=_BASE_TIME - timedelta(hours=i * 3),
                )
            )
            count_audit += 1
    db.flush()
    inserted["audit_logs"] = count_audit

    # 14. 2 Sample Report Records
    count_reports = 0
    report_defs = [
        ("executive_posture", "[DEMO] Executive Security Posture Report"),
        ("incident_response", "[DEMO] Incident Response Summary Report"),
    ]
    for i, (rtype, rtitle) in enumerate(report_defs):
        rid = _demo_uuid(organization_id, "report", i)
        if db.get(ReportRecord, rid) is None:
            db.add(
                ReportRecord(
                    id=rid,
                    organization_id=organization_id,
                    incident_id=inc_ids[0] if i == 1 else None,
                    title=rtitle,
                    report_type=rtype,
                    report_code=f"DEMO-RPT-{i + 1:03d}",
                    format="pdf",
                    is_synthetic=True,
                    summary_json={"synthetic": True, "notice": "Demonstration summary only."},
                    storage_bucket="reports",
                    storage_path=f"synthetic-demo/{organization_id}/demo_report_{i + 1}.pdf",
                    generated_by=actor_id,
                    status="ready",
                )
            )
            count_reports += 1
    db.flush()
    inserted["report_records"] = count_reports

    db.commit()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="DEMO_DATASET_SEEDED",
        resource_type="organization",
        resource_id=organization_id,
        ip_address=ip_address,
        metadata={"inserted_counts": inserted},
    )

    return {
        "inserted_counts": inserted,
        "status": get_demo_dataset_status(db, organization_id=organization_id),
    }


def reset_organization_demo_dataset(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    ip_address: str | None = None,
) -> Dict[str, object]:
    """Delete ONLY ``is_synthetic = True`` rows for one organization.

    Live records (``is_synthetic = False``) and immutable ``audit_logs`` are
    strictly preserved.
    """
    # Order respects FK dependencies cleanly across PostgreSQL and SQLite.
    delete_order = [
        ("report_records", ReportRecord),
        ("automation_executions", AutomationExecution),
        ("automation_workflows", AutomationWorkflow),
        ("ml_predictions", MLPrediction),
        ("ml_models", MLModel),
        ("notifications", Notification),
        ("vulnerability_findings", VulnerabilityFinding),
        ("scan_jobs", ScanJob),
        ("threat_indicators", ThreatIndicator),
        ("evidence_files", EvidenceFile),
        ("forensic_cases", ForensicCase),
        ("incidents", Incident),
        ("alerts", Alert),
        ("security_events", SecurityEvent),
        ("agents", Agent),
        ("assets", Asset),
    ]
    removed: Dict[str, int] = {}
    for name, model in delete_order:
        res = db.execute(
            delete(model).where(
                model.organization_id == organization_id,  # type: ignore[attr-defined]
                model.is_synthetic.is_(True),  # type: ignore[attr-defined]
            )
        )
        removed[name] = int(res.rowcount or 0)

    db.commit()

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="DEMO_DATASET_RESET",
        resource_type="organization",
        resource_id=organization_id,
        ip_address=ip_address,
        metadata={
            "removed_counts": removed,
            "immutable_audit_logs_preserved": True,
        },
    )

    return {
        "removed_counts": removed,
        "immutable_audit_logs_preserved": True,
        "status": get_demo_dataset_status(db, organization_id=organization_id),
    }

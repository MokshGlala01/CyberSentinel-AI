"""Configurable rule-based security event correlation engine."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.soc import Alert, Asset, CorrelationRule, Notification, SecurityEvent
from app.schemas.correlation import (
    CorrelationEvaluateResponse,
    CorrelationMatchDetail,
    CorrelationRuleCreateRequest,
    CorrelationRuleOut,
    CorrelationRuleUpdateRequest,
)
from app.services.audit_service import record_audit_event
from app.services.incident_service import auto_create_incident_from_alert

DEFAULT_CORRELATION_RULES: List[Dict[str, Any]] = [
    {
        "name": "Multiple Failed Authentication Events",
        "description": (
            "Detects repeated authentication failures (SSH, PAM, Windows 4625, "
            "or Linux auth) from the same source IP or host within the window."
        ),
        "rule_type": "failed_auth",
        "threshold": 3,
        "time_window_seconds": 300,
        "cooldown_seconds": 300,
        "severity": "high",
        "mitre_technique": "T1110.001",
        "is_enabled": True,
        "auto_create_incident": True,
        "incident_severity": "high",
        "playbook_key": "suspicious_authentication",
        "rule_query": {"exclude_success": True},
    },
    {
        "name": "Repeated Security Events From Same Source",
        "description": (
            "Correlates high-frequency event bursts originating from a single "
            "source IP or sensor host."
        ),
        "rule_type": "repeated_source",
        "threshold": 5,
        "time_window_seconds": 600,
        "cooldown_seconds": 300,
        "severity": "medium",
        "mitre_technique": "T1595",
        "is_enabled": True,
        "auto_create_incident": False,
        "incident_severity": "medium",
        "playbook_key": "unusual_network_activity",
        "rule_query": {},
    },
    {
        "name": "Unexpected File Integrity Changes",
        "description": (
            "Flags unauthorized or unexpected file integrity modifications across "
            "monitored endpoints (Wazuh syscheck / FIM)."
        ),
        "rule_type": "file_integrity",
        "threshold": 1,
        "time_window_seconds": 600,
        "cooldown_seconds": 300,
        "severity": "high",
        "mitre_technique": "T1565.001",
        "is_enabled": True,
        "auto_create_incident": True,
        "incident_severity": "high",
        "playbook_key": "file_integrity",
        "rule_query": {"ignore_verified_info": True},
    },
    {
        "name": "Repeated High-Severity Sensor Alerts",
        "description": (
            "Correlates repeated high or critical telemetry detections emitted by "
            "Wazuh, Snort, Windows Event, or ML anomaly detectors."
        ),
        "rule_type": "high_severity_sensor",
        "threshold": 3,
        "time_window_seconds": 900,
        "cooldown_seconds": 300,
        "severity": "critical",
        "mitre_technique": "T1190",
        "is_enabled": True,
        "auto_create_incident": True,
        "incident_severity": "critical",
        "playbook_key": "unusual_network_activity",
        "rule_query": {"severities": ["high", "critical"]},
    },
    {
        "name": "Suspicious Activity Across Registered Endpoints",
        "description": (
            "Detects suspicious medium/high/critical telemetry impacting registered "
            "organization assets and monitored endpoints."
        ),
        "rule_type": "endpoint_suspicious",
        "threshold": 2,
        "time_window_seconds": 900,
        "cooldown_seconds": 300,
        "severity": "high",
        "mitre_technique": "T1059",
        "is_enabled": True,
        "auto_create_incident": False,
        "incident_severity": "high",
        "playbook_key": "phishing_indicators",
        "rule_query": {"require_registered_asset": True},
    },
]

_SEVERITY_WEIGHT = {
    "info": 0.1,
    "low": 0.4,
    "medium": 0.8,
    "high": 1.3,
    "critical": 1.8,
}

_RULE_CATEGORY_LABELS = {
    "failed_auth": "suspicious_authentication",
    "repeated_source": "repeated_source_activity",
    "file_integrity": "file_integrity",
    "high_severity_sensor": "high_severity_sensor",
    "endpoint_suspicious": "endpoint_suspicious_activity",
}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def ensure_default_correlation_rules(
    db: Session, organization_id: UUID
) -> List[CorrelationRule]:
    """Seed the 5 baseline correlation rules for an organization if none exist."""
    existing = list(
        db.scalars(
            select(CorrelationRule)
            .where(CorrelationRule.organization_id == organization_id)
            .order_by(CorrelationRule.created_at.asc())
        ).all()
    )
    if existing:
        return existing

    for tpl in DEFAULT_CORRELATION_RULES:
        db.add(
            CorrelationRule(
                organization_id=organization_id,
                name=tpl["name"],
                description=tpl["description"],
                rule_type=tpl["rule_type"],
                threshold=tpl["threshold"],
                time_window_seconds=tpl["time_window_seconds"],
                cooldown_seconds=tpl["cooldown_seconds"],
                severity=tpl["severity"],
                mitre_technique=tpl["mitre_technique"],
                version=1,
                is_enabled=tpl["is_enabled"],
                auto_create_incident=tpl["auto_create_incident"],
                incident_severity=tpl["incident_severity"],
                playbook_key=tpl["playbook_key"],
                rule_query=tpl["rule_query"],
            )
        )
    db.commit()
    return list(
        db.scalars(
            select(CorrelationRule)
            .where(CorrelationRule.organization_id == organization_id)
            .order_by(CorrelationRule.created_at.asc())
        ).all()
    )


def to_rule_out(row: CorrelationRule) -> CorrelationRuleOut:
    return CorrelationRuleOut(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        description=row.description,
        rule_type=row.rule_type,
        threshold=row.threshold,
        time_window_seconds=row.time_window_seconds,
        cooldown_seconds=row.cooldown_seconds,
        severity=row.severity,
        mitre_technique=row.mitre_technique,
        version=row.version,
        is_enabled=row.is_enabled,
        auto_create_incident=row.auto_create_incident,
        incident_severity=row.incident_severity,
        playbook_key=row.playbook_key,
        rule_query=dict(row.rule_query or {}),
        last_triggered_at=row.last_triggered_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def create_correlation_rule(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID,
    payload: CorrelationRuleCreateRequest,
    ip_address: str | None = None,
) -> CorrelationRuleOut:
    """Create a custom correlation rule scoped to the active organization."""
    ensure_default_correlation_rules(db, organization_id)
    duplicate = db.scalar(
        select(CorrelationRule.id).where(
            CorrelationRule.organization_id == organization_id,
            CorrelationRule.name == payload.name.strip(),
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Correlation rule '{payload.name.strip()}' already exists.",
        )

    rule = CorrelationRule(
        organization_id=organization_id,
        name=payload.name.strip(),
        description=payload.description,
        rule_type=payload.rule_type,
        threshold=payload.threshold,
        time_window_seconds=payload.time_window_seconds,
        cooldown_seconds=payload.cooldown_seconds,
        severity=payload.severity,
        mitre_technique=payload.mitre_technique,
        version=1,
        is_enabled=payload.is_enabled,
        auto_create_incident=payload.auto_create_incident,
        incident_severity=payload.incident_severity,
        playbook_key=payload.playbook_key,
        rule_query=dict(payload.rule_query or {}),
        created_by=actor_id,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="CORRELATION_RULE_CREATED",
        resource_type="correlation_rule",
        resource_id=rule.id,
        ip_address=ip_address,
        metadata={
            "name": rule.name,
            "rule_type": rule.rule_type,
            "threshold": rule.threshold,
            "version": rule.version,
        },
    )
    return to_rule_out(rule)


def update_correlation_rule(
    db: Session,
    *,
    organization_id: UUID,
    rule_id: UUID,
    actor_id: UUID,
    payload: CorrelationRuleUpdateRequest,
    ip_address: str | None = None,
) -> CorrelationRuleOut:
    """Update a correlation rule and automatically bump its rule version."""
    rule = db.scalar(
        select(CorrelationRule).where(
            CorrelationRule.id == rule_id,
            CorrelationRule.organization_id == organization_id,
        )
    )
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Correlation rule not found in active organization.",
        )

    previous_version = rule.version
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return to_rule_out(rule)

    if "name" in updates and updates["name"] is not None:
        clean_name = updates["name"].strip()
        dup = db.scalar(
            select(CorrelationRule.id).where(
                CorrelationRule.organization_id == organization_id,
                CorrelationRule.name == clean_name,
                CorrelationRule.id != rule.id,
            )
        )
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Correlation rule '{clean_name}' already exists.",
            )
        updates["name"] = clean_name

    for field, val in updates.items():
        setattr(rule, field, val)

    rule.version = previous_version + 1
    db.add(rule)
    db.commit()
    db.refresh(rule)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_id=actor_id,
        action="CORRELATION_RULE_UPDATED",
        resource_type="correlation_rule",
        resource_id=rule.id,
        ip_address=ip_address,
        metadata={
            "name": rule.name,
            "previous_version": previous_version,
            "new_version": rule.version,
            "updated_fields": sorted(updates.keys()),
        },
    )
    return to_rule_out(rule)


def _is_failed_auth_event(ev: SecurityEvent) -> bool:
    haystack = " ".join(
        [
            (ev.event_category or "").lower(),
            (ev.event_type or "").lower(),
            (ev.description or "").lower(),
            (ev.rule_id or "").lower(),
        ]
    )
    if "login_success" in haystack or "accepted password" in haystack:
        return False
    return any(
        token in haystack
        for token in (
            "failed password",
            "login_failed",
            "authentication_failure",
            "authentication failed",
            "brute force",
            "brute-force",
            "4625",
            "5712",
            "auth_fail",
            "invalid user",
        )
    )


def _is_file_integrity_event(ev: SecurityEvent) -> bool:
    category = (ev.event_category or "").lower()
    haystack = " ".join(
        [
            category,
            (ev.event_type or "").lower(),
            (ev.description or "").lower(),
        ]
    )
    if "checksum verified" in haystack and ev.severity == "info":
        return False
    if category == "file_integrity":
        return True
    return any(
        token in haystack
        for token in ("file_modified", "syscheck", "file integrity", "tamper", "/etc/passwd")
    )


def _match_rule_groups(
    rule: CorrelationRule,
    events: List[SecurityEvent],
    registered_hosts: set[str],
    registered_ips: set[str],
) -> Dict[str, List[SecurityEvent]]:
    """Group candidate matching security events by correlation entity key."""
    groups: Dict[str, List[SecurityEvent]] = defaultdict(list)

    for ev in events:
        if rule.rule_type == "failed_auth":
            if _is_failed_auth_event(ev):
                key = str(ev.source_ip) if ev.source_ip else (ev.hostname or ev.source)
                groups[key].append(ev)

        elif rule.rule_type == "repeated_source":
            key = str(ev.source_ip) if ev.source_ip else (ev.hostname or ev.source)
            groups[key].append(ev)

        elif rule.rule_type == "file_integrity":
            if _is_file_integrity_event(ev):
                key = ev.hostname or str(ev.source_ip or ev.source)
                groups[key].append(ev)

        elif rule.rule_type == "high_severity_sensor":
            if ev.severity in {"high", "critical"}:
                key = f"{ev.source}:{ev.hostname or ev.source_ip or 'global'}"
                groups[key].append(ev)

        elif rule.rule_type == "endpoint_suspicious":
            host_match = bool(ev.hostname and ev.hostname.lower() in registered_hosts)
            ip_match = bool(
                (ev.source_ip and str(ev.source_ip) in registered_ips)
                or (ev.destination_ip and str(ev.destination_ip) in registered_ips)
            )
            has_registered = (
                (host_match or ip_match) if (registered_hosts or registered_ips) else True
            )
            if has_registered and ev.severity in {"medium", "high", "critical"}:
                key = ev.hostname or str(ev.destination_ip or ev.source_ip or "endpoint")
                groups[key].append(ev)

    return groups


def _find_window_burst(
    sorted_events: List[SecurityEvent],
    threshold: int,
    window_seconds: int,
) -> List[SecurityEvent] | None:
    """Return the most recent cluster satisfying threshold events within window_seconds."""
    if len(sorted_events) < threshold:
        return None
    window = timedelta(seconds=window_seconds)
    best_cluster: List[SecurityEvent] | None = None
    left = 0
    for right in range(len(sorted_events)):
        right_ts = _ensure_utc(sorted_events[right].occurred_at)
        while _ensure_utc(sorted_events[left].occurred_at) < right_ts - window:
            left += 1
        cluster = sorted_events[left : right + 1]
        if len(cluster) >= threshold:
            best_cluster = cluster
    return best_cluster


def _compute_confidence(rule: CorrelationRule, match_count: int) -> float:
    base = 0.58 + (_SEVERITY_WEIGHT.get(rule.severity, 0.5) * 0.14)
    excess = max(0, match_count - rule.threshold)
    return round(min(0.99, base + min(excess, 5) * 0.04), 2)


def run_correlation_engine(
    db: Session,
    *,
    organization_id: UUID,
    dataset_mode: Literal["live", "imported", "synthetic"] = "synthetic",
    rule_ids: List[UUID] | None = None,
    lookback_hours: int | None = None,
    actor_id: UUID | None = None,
    record_audit: bool = True,
) -> CorrelationEvaluateResponse:
    """Evaluate enabled correlation rules against isolated events, creating deduplicated alerts."""
    rules = ensure_default_correlation_rules(db, organization_id)
    active_rules = [
        r
        for r in rules
        if r.is_enabled and (rule_ids is None or r.id in set(rule_ids))
    ]

    event_query = select(SecurityEvent).where(
        SecurityEvent.organization_id == organization_id,
    )
    if lookback_hours is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
        event_query = event_query.where(SecurityEvent.occurred_at >= cutoff)
    if dataset_mode == "synthetic":
        event_query = event_query.where(SecurityEvent.is_synthetic.is_(True))
    elif dataset_mode == "imported":
        event_query = event_query.where(
            SecurityEvent.is_synthetic.is_(False),
            SecurityEvent.ingest_source_type == "imported",
        )
    else:
        event_query = event_query.where(
            SecurityEvent.is_synthetic.is_(False),
            SecurityEvent.ingest_source_type == "live",
        )

    events = list(
        db.scalars(event_query.order_by(SecurityEvent.occurred_at.asc())).all()
    )

    assets = list(
        db.scalars(select(Asset).where(Asset.organization_id == organization_id)).all()
    )
    registered_hosts = {a.hostname.lower() for a in assets}
    registered_ips = {str(a.ip_address) for a in assets}

    is_synthetic = dataset_mode == "synthetic"
    matches_out: List[CorrelationMatchDetail] = []
    alerts_created = 0
    alerts_deduplicated = 0
    cooldown_suppressed = 0
    incidents_auto_created = 0

    for rule in active_rules:
        groups = _match_rule_groups(rule, events, registered_hosts, registered_ips)
        for entity_key, group_events in groups.items():
            group_events.sort(key=lambda e: _ensure_utc(e.occurred_at))
            cluster = _find_window_burst(
                group_events, rule.threshold, rule.time_window_seconds
            )
            if not cluster:
                continue

            latest_event = cluster[-1]
            latest_ts = _ensure_utc(latest_event.occurred_at)
            event_id_strs = [str(ev.id) for ev in cluster]
            dedup_key = f"{rule.id}:v{rule.version}:{entity_key}:syn={int(is_synthetic)}"

            existing_alerts = list(
                db.scalars(
                    select(Alert)
                    .where(
                        Alert.organization_id == organization_id,
                        Alert.dedup_key == dedup_key,
                    )
                    .order_by(Alert.detected_at.desc())
                ).all()
            )

            # Check active alert or cooldown window suppression
            cooldown_cutoff = latest_ts - timedelta(seconds=rule.cooldown_seconds)
            active_match: Alert | None = None
            in_cooldown = False

            for candidate in existing_alerts:
                cand_ts = _ensure_utc(candidate.detected_at)
                if candidate.status not in {"resolved", "false_positive"}:
                    active_match = candidate
                    if rule.cooldown_seconds > 0 and cand_ts >= cooldown_cutoff:
                        in_cooldown = True
                    break
                if rule.cooldown_seconds > 0 and cand_ts >= cooldown_cutoff:
                    active_match = candidate
                    in_cooldown = True
                    break

            if active_match is not None:
                merged = list(
                    dict.fromkeys([*(active_match.linked_event_ids or []), *event_id_strs])
                )
                active_match.linked_event_ids = merged
                db.add(active_match)
                if in_cooldown:
                    cooldown_suppressed += 1
                    action: Literal["alert_created", "deduplicated", "cooldown_suppressed"] = (
                        "cooldown_suppressed"
                    )
                else:
                    alerts_deduplicated += 1
                    action = "deduplicated"
                matches_out.append(
                    CorrelationMatchDetail(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        rule_type=rule.rule_type,
                        rule_version=rule.version,
                        entity_key=entity_key,
                        matched_event_count=len(cluster),
                        action=action,
                        alert_id=active_match.id,
                    )
                )
                continue

            confidence = _compute_confidence(rule, len(cluster))
            prefix = "[Synthetic] " if is_synthetic else ""
            title = f"{prefix}{rule.name}: {entity_key}"
            desc = (
                f"Rule '{rule.name}' (v{rule.version}) matched {len(cluster)} "
                f"{dataset_mode} event(s) on '{entity_key}' within "
                f"{rule.time_window_seconds}s (threshold={rule.threshold})."
            )
            alert = Alert(
                organization_id=organization_id,
                asset_id=latest_event.asset_id,
                event_id=latest_event.id,
                rule_id=rule.id,
                rule_version=rule.version,
                source=latest_event.source or "correlation_engine",
                alert_category=_RULE_CATEGORY_LABELS.get(rule.rule_type, rule.rule_type),
                title=title[:255],
                description=desc,
                severity=rule.severity,
                status="new",
                confidence_score=confidence,
                ml_anomaly_score=confidence,
                dedup_key=dedup_key,
                linked_event_ids=event_id_strs,
                is_synthetic=is_synthetic,
                detected_at=latest_ts,
            )
            db.add(alert)
            db.flush()

            rule.last_triggered_at = latest_ts
            db.add(rule)

            db.add(
                Notification(
                    organization_id=organization_id,
                    title=f"Correlation Alert ({rule.severity.upper()})",
                    message=title[:255],
                    severity=rule.severity,
                    link_path="/dashboard/alerts",
                )
            )

            created_incident_id: UUID | None = None
            created_case_number: str | None = None
            if rule.auto_create_incident:
                inc_sev = rule.incident_severity or (
                    rule.severity
                    if rule.severity in {"low", "medium", "high", "critical"}
                    else "high"
                )
                incident = auto_create_incident_from_alert(
                    db,
                    organization_id=organization_id,
                    alert=alert,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    rule_version=rule.version,
                    incident_severity=inc_sev,
                    playbook_key=rule.playbook_key,
                )
                created_incident_id = incident.id
                created_case_number = incident.case_number
                incidents_auto_created += 1

            alerts_created += 1
            matches_out.append(
                CorrelationMatchDetail(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    rule_type=rule.rule_type,
                    rule_version=rule.version,
                    entity_key=entity_key,
                    matched_event_count=len(cluster),
                    action="alert_created",
                    alert_id=alert.id,
                    incident_id=created_incident_id,
                    incident_case_number=created_case_number,
                )
            )

    db.commit()

    if record_audit:
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="CORRELATION_EVALUATED",
            resource_type="correlation_rule",
            metadata={
                "dataset_mode": dataset_mode,
                "evaluated_events": len(events),
                "evaluated_rules": len(active_rules),
                "alerts_created": alerts_created,
                "alerts_deduplicated": alerts_deduplicated,
                "cooldown_suppressed": cooldown_suppressed,
                "incidents_auto_created": incidents_auto_created,
            },
        )

    return CorrelationEvaluateResponse(
        organization_id=organization_id,
        dataset_mode=dataset_mode,
        evaluated_events=len(events),
        evaluated_rules=len(active_rules),
        alerts_created=alerts_created,
        alerts_deduplicated=alerts_deduplicated,
        cooldown_suppressed=cooldown_suppressed,
        incidents_auto_created=incidents_auto_created,
        matches=matches_out,
    )

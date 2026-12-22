"""Append-only audit logging service."""

import ipaddress
from typing import Any, Dict
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.soc import AuditLog


def _normalize_ip(ip_address: str | None) -> str | None:
    """Return a valid IP literal for PostgreSQL INET columns, or None."""
    if not ip_address:
        return None
    try:
        return str(ipaddress.ip_address(ip_address.strip()))
    except ValueError:
        return None


def record_audit_event(
    db: Session,
    *,
    organization_id: UUID,
    actor_id: UUID | None,
    action: str,
    resource_type: str,
    resource_id: UUID | None = None,
    outcome: str = "allowed",
    ip_address: str | None = None,
    metadata: Dict[str, Any] | None = None,
) -> AuditLog:
    """Persist an immutable audit log entry inside the active organization."""
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=_normalize_ip(ip_address),
        metadata_json=metadata or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry

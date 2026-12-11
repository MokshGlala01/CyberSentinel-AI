"""Repository for organization-isolated SIEM security_events queries and aggregations."""

from datetime import datetime
from typing import Dict, List, Literal, Sequence, Tuple
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.soc import SecurityEvent

DatasetMode = Literal["live", "imported", "synthetic", "non_synthetic"]


def _apply_dataset_mode(stmt, organization_id: UUID, dataset_mode: DatasetMode):
    """Apply strict tenant and synthetic-vs-live dataset isolation."""
    stmt = stmt.where(SecurityEvent.organization_id == organization_id)
    if dataset_mode == "synthetic":
        return stmt.where(
            SecurityEvent.is_synthetic.is_(True),
            SecurityEvent.ingest_source_type == "synthetic",
        )
    if dataset_mode == "imported":
        return stmt.where(
            SecurityEvent.is_synthetic.is_(False),
            SecurityEvent.ingest_source_type == "imported",
        )
    if dataset_mode == "non_synthetic":
        return stmt.where(SecurityEvent.is_synthetic.is_(False))
    # Default: live monitoring strictly excludes imported & synthetic records
    return stmt.where(
        SecurityEvent.is_synthetic.is_(False),
        SecurityEvent.ingest_source_type == "live",
    )


def _apply_event_filters(
    stmt,
    *,
    q: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
):
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.lower())
    if source:
        stmt = stmt.where(SecurityEvent.source == source.lower())
    if start_date:
        stmt = stmt.where(SecurityEvent.occurred_at >= start_date)
    if end_date:
        stmt = stmt.where(SecurityEvent.occurred_at <= end_date)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.hostname.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.destination_ip.ilike(pattern),
                SecurityEvent.rule_id.ilike(pattern),
                SecurityEvent.event_category.ilike(pattern),
                SecurityEvent.description.ilike(pattern),
                SecurityEvent.event_type.ilike(pattern),
            )
        )
    return stmt


class SecurityEventRepository:
    """Data access layer for normalized security events."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def find_existing_dedup_hashes(
        self, organization_id: UUID, hashes: Sequence[str]
    ) -> set[str]:
        if not hashes:
            return set()
        rows = self.db.scalars(
            select(SecurityEvent.dedup_hash).where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.dedup_hash.in_(list(hashes)),
            )
        ).all()
        return {h for h in rows if h is not None}

    def bulk_insert(self, events: Sequence[SecurityEvent]) -> None:
        if not events:
            return
        self.db.add_all(events)
        self.db.commit()

    def get_by_id(self, organization_id: UUID, event_id: UUID) -> SecurityEvent | None:
        return self.db.scalar(
            select(SecurityEvent).where(
                SecurityEvent.id == event_id,
                SecurityEvent.organization_id == organization_id,
            )
        )

    def list_paginated(
        self,
        *,
        organization_id: UUID,
        dataset_mode: DatasetMode = "live",
        page: int = 1,
        page_size: int = 25,
        q: str | None = None,
        severity: str | None = None,
        source: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
    ) -> Tuple[List[SecurityEvent], int]:
        base = _apply_dataset_mode(select(SecurityEvent), organization_id, dataset_mode)
        filtered = _apply_event_filters(
            base,
            q=q,
            severity=severity,
            source=source,
            start_date=start_date,
            end_date=end_date,
        )

        count_stmt = select(func.count()).select_from(filtered.subquery())
        total = int(self.db.scalar(count_stmt) or 0)

        offset = (page - 1) * page_size
        items = list(
            self.db.scalars(
                filtered.order_by(SecurityEvent.occurred_at.desc())
                .offset(offset)
                .limit(page_size)
            ).all()
        )
        return items, total

    def list_for_export(
        self,
        *,
        organization_id: UUID,
        dataset_mode: DatasetMode = "live",
        q: str | None = None,
        severity: str | None = None,
        source: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 2000,
    ) -> List[SecurityEvent]:
        base = _apply_dataset_mode(select(SecurityEvent), organization_id, dataset_mode)
        filtered = _apply_event_filters(
            base,
            q=q,
            severity=severity,
            source=source,
            start_date=start_date,
            end_date=end_date,
        )
        return list(
            self.db.scalars(
                filtered.order_by(SecurityEvent.occurred_at.desc()).limit(limit)
            ).all()
        )

    def count_total(self, organization_id: UUID, dataset_mode: DatasetMode) -> int:
        stmt = _apply_dataset_mode(select(SecurityEvent.id), organization_id, dataset_mode)
        return int(self.db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)

    def severity_counts(
        self, organization_id: UUID, dataset_mode: DatasetMode
    ) -> Dict[str, int]:
        stmt = _apply_dataset_mode(
            select(SecurityEvent.severity, func.count(SecurityEvent.id)),
            organization_id,
            dataset_mode,
        ).group_by(SecurityEvent.severity)
        rows = self.db.execute(stmt).all()
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for sev, cnt in rows:
            if sev in counts:
                counts[sev] = int(cnt)
        return counts

    def source_counts(
        self, organization_id: UUID, dataset_mode: DatasetMode
    ) -> Dict[str, int]:
        stmt = _apply_dataset_mode(
            select(SecurityEvent.source, func.count(SecurityEvent.id)),
            organization_id,
            dataset_mode,
        ).group_by(SecurityEvent.source)
        rows = self.db.execute(stmt).all()
        return {str(src): int(cnt) for src, cnt in rows}

    def recent_events(
        self,
        organization_id: UUID,
        dataset_mode: DatasetMode,
        limit: int = 10,
    ) -> List[SecurityEvent]:
        stmt = _apply_dataset_mode(select(SecurityEvent), organization_id, dataset_mode)
        return list(
            self.db.scalars(stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)).all()
        )

    def events_for_trends(
        self, organization_id: UUID, dataset_mode: DatasetMode, limit: int = 1500
    ) -> List[Tuple[datetime, str]]:
        stmt = _apply_dataset_mode(
            select(SecurityEvent.occurred_at, SecurityEvent.severity),
            organization_id,
            dataset_mode,
        )
        rows = self.db.execute(
            stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)
        ).all()
        return [(occurred_at, str(severity)) for occurred_at, severity in rows]

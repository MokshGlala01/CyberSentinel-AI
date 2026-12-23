"""Repositories for organization-scoped assets, agents, alerts, incidents, notifications."""

from datetime import datetime, timezone
from typing import List
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.soc import Agent, Alert, Asset, Incident, IntegrationSetting, Notification


class SocRepository:
    """Data access layer for core SOC domain entities."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def list_assets(
        self, organization_id: UUID, is_synthetic: bool | None = None
    ) -> List[Asset]:
        stmt = select(Asset).where(Asset.organization_id == organization_id)
        if is_synthetic is not None:
            stmt = stmt.where(Asset.is_synthetic.is_(is_synthetic))
        return list(self.db.scalars(stmt.order_by(Asset.created_at.desc())).all())

    def count_active_assets(
        self, organization_id: UUID, is_synthetic: bool | None = None
    ) -> int:
        stmt = select(func.count(Asset.id)).where(
            Asset.organization_id == organization_id,
            Asset.status != "decommissioned",
        )
        if is_synthetic is not None:
            stmt = stmt.where(Asset.is_synthetic.is_(is_synthetic))
        return int(self.db.scalar(stmt) or 0)

    def list_agents(self, organization_id: UUID) -> List[Agent]:
        return list(
            self.db.scalars(
                select(Agent)
                .where(Agent.organization_id == organization_id)
                .order_by(Agent.created_at.desc())
            ).all()
        )

    def get_agent_by_external_id(
        self, organization_id: UUID, external_agent_id: str
    ) -> Agent | None:
        return self.db.scalar(
            select(Agent).where(
                Agent.organization_id == organization_id,
                Agent.external_agent_id == external_agent_id,
            )
        )

    def count_critical_open_alerts(
        self, organization_id: UUID, is_synthetic: bool | None = None
    ) -> int:
        stmt = select(func.count(Alert.id)).where(
            Alert.organization_id == organization_id,
            Alert.severity == "critical",
            Alert.is_false_positive.is_(False),
            Alert.status.in_(["new", "triaged", "escalated"]),
        )
        if is_synthetic is not None:
            stmt = stmt.where(Alert.is_synthetic.is_(is_synthetic))
        return int(self.db.scalar(stmt) or 0)

    def count_incidents_by_status(
        self, organization_id: UUID, is_synthetic: bool | None = None
    ) -> dict[str, int]:
        stmt = select(Incident.status, func.count(Incident.id)).where(
            Incident.organization_id == organization_id
        )
        if is_synthetic is not None:
            stmt = stmt.where(Incident.is_synthetic.is_(is_synthetic))
        rows = self.db.execute(stmt.group_by(Incident.status)).all()
        counts = {
            "new": 0,
            "triaged": 0,
            "investigating": 0,
            "containment_proposed": 0,
            "resolved": 0,
            "closed": 0,
            "open": 0,
            "contained": 0,
            "eradicated": 0,
        }
        for st, cnt in rows:
            if st in counts:
                counts[st] = int(cnt)
        return counts

    def list_notifications(
        self, organization_id: UUID, user_id: UUID, limit: int = 50
    ) -> List[Notification]:
        return list(
            self.db.scalars(
                select(Notification)
                .where(
                    Notification.organization_id == organization_id,
                    (Notification.recipient_id.is_(None))
                    | (Notification.recipient_id == user_id),
                )
                .order_by(Notification.created_at.desc())
                .limit(limit)
            ).all()
        )

    def mark_notification_read(
        self, organization_id: UUID, user_id: UUID, notification_id: UUID
    ) -> Notification | None:
        notif = self.db.scalar(
            select(Notification).where(
                Notification.id == notification_id,
                Notification.organization_id == organization_id,
                (Notification.recipient_id.is_(None))
                | (Notification.recipient_id == user_id),
            )
        )
        if notif is None:
            return None
        notif.is_read = True
        notif.read_at = datetime.now(timezone.utc)
        self.db.add(notif)
        self.db.commit()
        self.db.refresh(notif)
        return notif

    def list_integrations(self, organization_id: UUID) -> List[IntegrationSetting]:
        return list(
            self.db.scalars(
                select(IntegrationSetting)
                .where(IntegrationSetting.organization_id == organization_id)
                .order_by(IntegrationSetting.provider.asc())
            ).all()
        )

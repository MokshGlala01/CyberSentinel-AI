"""Database-derived Network Monitoring, sensor health, and observed topology service."""

from __future__ import annotations

from collections import defaultdict
from datetime import timezone
from typing import Any, Dict, List, Literal, Tuple
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.soc import Agent, Asset, SecurityEvent
from app.schemas.integrations import (
    NetworkAgentItem,
    NetworkAssetItem,
    NetworkOverviewResponse,
    NetworkTopologyEdge,
    NetworkTopologyNode,
    NetworkTrendPoint,
    ObservedNetworkEvent,
    ProtocolMetric,
)

SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def build_network_overview(
    db: Session,
    *,
    organization_id: UUID,
    dataset_mode: Literal["live", "demo"] = "live",
) -> NetworkOverviewResponse:
    """Assemble network monitoring metrics and topology strictly from observed DB records."""
    assets = db.scalars(
        select(Asset).where(Asset.organization_id == organization_id).order_by(Asset.hostname.asc())
    ).all()
    agents = db.scalars(
        select(Agent)
        .where(Agent.organization_id == organization_id)
        .order_by(Agent.agent_name.asc())
    ).all()

    events_stmt = (
        select(SecurityEvent)
        .where(
            SecurityEvent.organization_id == organization_id,
            SecurityEvent.is_synthetic.is_(dataset_mode == "demo"),
        )
        .order_by(SecurityEvent.occurred_at.desc())
        .limit(400)
    )
    events = db.scalars(events_stmt).all()

    has_live_telemetry = any(ev.ingest_source_type == "live" for ev in events)
    has_imported_sample = any(ev.ingest_source_type == "imported" for ev in events)
    snort_online = any(ag.agent_type == "snort" and ag.status == "online" for ag in agents)
    wazuh_online = any(ag.agent_type == "wazuh" and ag.status == "online" for ag in agents)

    if dataset_mode == "demo":
        monitoring_notice = (
            "Demo Mode active: displaying isolated synthetic demonstration traffic "
            "and RFC 5737 test hosts."
        )
    elif has_live_telemetry:
        monitoring_notice = (
            "Displaying telemetry reported by connected Wazuh/Snort sensors. "
            "Edge visibility covers only logged sensor alerts and registered assets "
            "(no uninstrumented packet capture)."
        )
    elif has_imported_sample:
        monitoring_notice = (
            "Displaying offline imported sample logs (Snort/Wazuh fallback). "
            "No live packet visibility is active until an isolated lab sensor is connected."
        )
    else:
        monitoring_notice = (
            "No live network events or sensor telemetry recorded yet for this organization. "
            "Sync Wazuh agents, ingest Snort alerts, or import offline sample logs."
        )

    agent_count_by_asset: Dict[UUID, int] = defaultdict(int)
    for ag in agents:
        if ag.asset_id:
            agent_count_by_asset[ag.asset_id] += 1

    asset_items = [
        NetworkAssetItem(
            id=a.id,
            hostname=a.hostname,
            ip_address=a.ip_address,
            os_family=a.os_family,
            asset_type=a.asset_type,
            criticality=a.criticality,
            status=a.status,
            agent_count=agent_count_by_asset.get(a.id, 0),
        )
        for a in assets
    ]

    agent_items = [
        NetworkAgentItem(
            id=ag.id,
            asset_id=ag.asset_id,
            agent_name=ag.agent_name,
            agent_type=ag.agent_type,
            external_agent_id=ag.external_agent_id,
            version=ag.version,
            status=ag.status,
            last_heartbeat_at=ag.last_heartbeat_at,
            os_name=(ag.metadata_json or {}).get("os_name"),
            ip_address=(ag.metadata_json or {}).get("ip_address"),
        )
        for ag in agents
    ]

    sensor_counts: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"total": 0, "online": 0, "degraded": 0, "offline": 0}
    )
    for ag in agents:
        bucket = sensor_counts[ag.agent_type]
        bucket["total"] += 1
        if ag.status == "online":
            bucket["online"] += 1
        elif ag.status == "degraded":
            bucket["degraded"] += 1
        else:
            bucket["offline"] += 1

    sensor_health = [
        {"sensor_type": s_type, **counts} for s_type, counts in sorted(sensor_counts.items())
    ]

    proto_counts: Dict[str, int] = defaultdict(int)
    trend_buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "high_critical": 0})
    observed_events: List[ObservedNetworkEvent] = []

    for ev in events:
        if ev.protocol:
            proto_counts[ev.protocol.upper()] += 1
        elif ev.source == "snort":
            proto_counts["UNKNOWN"] += 1

        ts = ev.occurred_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        hour_key = ts.astimezone(timezone.utc).strftime("%m-%d %H:00")
        trend_buckets[hour_key]["total"] += 1
        if ev.severity in {"high", "critical"}:
            trend_buckets[hour_key]["high_critical"] += 1

        if (
            ev.source in {"snort", "wazuh", "nmap"}
            or ev.source_ip is not None
            or ev.destination_ip is not None
        ) and len(observed_events) < 50:
            observed_events.append(
                ObservedNetworkEvent(
                    id=ev.id,
                    source=ev.source,
                    hostname=ev.hostname,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    protocol=ev.protocol,
                    event_category=ev.event_category,
                    severity=ev.severity,
                    rule_id=ev.rule_id,
                    description=ev.description,
                    ingest_source_type=ev.ingest_source_type,
                    occurred_at=ev.occurred_at,
                )
            )

    protocol_distribution = [
        ProtocolMetric(protocol=proto, count=count)
        for proto, count in sorted(proto_counts.items(), key=lambda x: (-x[1], x[0]))
    ]
    event_trends = [
        NetworkTrendPoint(
            bucket=bucket,
            total=vals["total"],
            high_critical=vals["high_critical"],
        )
        for bucket, vals in sorted(trend_buckets.items())[-12:]
    ]

    # Build topology strictly from known Asset/Agent pairs and observed src->dst IPs
    nodes: Dict[str, NetworkTopologyNode] = {}
    ip_to_node_id: Dict[str, str] = {}
    asset_uuid_to_node_id: Dict[UUID, str] = {}

    for a in assets:
        nid = f"asset:{a.id}"
        asset_uuid_to_node_id[a.id] = nid
        ip_to_node_id[a.ip_address] = nid
        nodes[nid] = NetworkTopologyNode(
            id=nid,
            label=a.hostname,
            node_type="asset",
            ip_address=a.ip_address,
            status=a.status,
            criticality=a.criticality,
            event_count=0,
        )

    edges_map: Dict[Tuple[str, str, str], NetworkTopologyEdge] = {}

    for ag in agents:
        sensor_nid = f"sensor:{ag.id}"
        ag_ip = (ag.metadata_json or {}).get("ip_address")
        nodes[sensor_nid] = NetworkTopologyNode(
            id=sensor_nid,
            label=f"{ag.agent_name} ({ag.agent_type})",
            node_type="sensor",
            ip_address=ag_ip,
            status=ag.status,
            event_count=0,
        )
        if ag.asset_id and ag.asset_id in asset_uuid_to_node_id:
            target_nid = asset_uuid_to_node_id[ag.asset_id]
            ek = (sensor_nid, target_nid, "monitors")
            edges_map[ek] = NetworkTopologyEdge(
                source=sensor_nid,
                target=target_nid,
                relation="monitors",
                protocol=ag.agent_type.upper(),
                event_count=1,
                max_severity="info",
            )

    for ev in events:
        if not ev.source_ip or not ev.destination_ip:
            continue
        if ev.source_ip == ev.destination_ip:
            continue

        src_nid = ip_to_node_id.get(ev.source_ip)
        if src_nid is None:
            src_nid = f"ip:{ev.source_ip}"
            ip_to_node_id[ev.source_ip] = src_nid
            is_rfc_internal = ev.source_ip.startswith(("10.", "192.168.", "172."))
            nodes[src_nid] = NetworkTopologyNode(
                id=src_nid,
                label=ev.source_ip,
                node_type="internal_ip" if is_rfc_internal else "external_ip",
                ip_address=ev.source_ip,
                status="observed",
                event_count=0,
            )
        dst_nid = ip_to_node_id.get(ev.destination_ip)
        if dst_nid is None:
            dst_nid = f"ip:{ev.destination_ip}"
            ip_to_node_id[ev.destination_ip] = dst_nid
            is_rfc_internal = ev.destination_ip.startswith(("10.", "192.168.", "172."))
            nodes[dst_nid] = NetworkTopologyNode(
                id=dst_nid,
                label=ev.destination_ip,
                node_type="internal_ip" if is_rfc_internal else "external_ip",
                ip_address=ev.destination_ip,
                status="observed",
                event_count=0,
            )

        nodes[src_nid].event_count += 1
        nodes[dst_nid].event_count += 1

        ek = (src_nid, dst_nid, "observed_traffic")
        existing_edge = edges_map.get(ek)
        if existing_edge is None:
            edges_map[ek] = NetworkTopologyEdge(
                source=src_nid,
                target=dst_nid,
                relation="observed_traffic",
                protocol=ev.protocol,
                event_count=1,
                max_severity=ev.severity,
            )
        else:
            existing_edge.event_count += 1
            existing_edge.max_severity = _max_severity(existing_edge.max_severity, ev.severity)

    online_agents = sum(1 for a in agents if a.status == "online")
    summary: Dict[str, Any] = {
        "total_assets": len(assets),
        "total_agents": len(agents),
        "online_agents": online_agents,
        "offline_agents": sum(1 for a in agents if a.status == "offline"),
        "observed_network_events": len(observed_events),
        "total_events_analyzed": len(events),
        "snort_sensor_active": snort_online,
        "wazuh_manager_active": wazuh_online,
        "observed_edges": len(edges_map),
    }

    return NetworkOverviewResponse(
        dataset_mode=dataset_mode,
        has_live_sensor_telemetry=has_live_telemetry,
        has_imported_sample_telemetry=has_imported_sample,
        monitoring_notice=monitoring_notice,
        summary=summary,
        assets=asset_items,
        agents=agent_items,
        sensor_health=sensor_health,
        protocol_distribution=protocol_distribution,
        event_trends=event_trends,
        observed_events=observed_events,
        topology_nodes=list(nodes.values())[:40],
        topology_edges=list(edges_map.values())[:60],
    )

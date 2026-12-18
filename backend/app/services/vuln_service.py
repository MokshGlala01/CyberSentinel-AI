"""Authorized vulnerability assessment, safe header/TLS checks, and Nmap/ZAP imports."""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.adapters.base import normalize_severity
from app.models.soc import Asset, ScanJob, VulnerabilityFinding
from app.schemas.phase9 import (
    AssetAuthorizeRequest,
    ScanApprovalRequest,
    ScanJobOut,
    ScanReportImportRequest,
    ScanRequestCreate,
    VulnerabilityFindingDetailOut,
    VulnerabilityUpdateRequest,
)
from app.schemas.soc import AssetOut
from app.services.audit_service import record_audit_event

ALLOWED_LAB_EXACT_HOSTS = {
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "security-lab",
    "test-ubuntu",
    "lab-wazuh-manager",
    "lab-ubuntu-endpoint-01",
    "lab-web-dmz-01",
}


def create_assessment_httpx_client(timeout: float = 5.0) -> httpx.Client:
    """Safe, short-timeout HTTP inspection client following zero arbitrary redirects."""
    return httpx.Client(verify=True, timeout=timeout, follow_redirects=False)


def _is_allowlisted_host_or_ip(host: str) -> bool:
    clean = host.strip().lower().strip("[]")
    if not clean:
        return False
    if clean in ALLOWED_LAB_EXACT_HOSTS or clean.endswith(".lab") or clean.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False

    # Block link-local / cloud metadata (169.254.0.0/16) and public internet IPs explicitly
    if ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    # Permit RFC 1918 lab ranges (e.g. 192.168.56.x VirtualBox, 10.x, 172.16-31.x) and loopback
    return bool(ip_obj.is_private or ip_obj.is_loopback)


def validate_lab_target_url(raw_url: str | None) -> str | None:
    """Ensure optional target_url uses http/https and points strictly to an allowlisted lab host."""
    if raw_url is None or not raw_url.strip():
        return None
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "target_url must be a valid http:// or https:// URL "
                "pointing to an authorized lab asset."
            ),
        )
    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Embedded credentials in target_url are prohibited.",
        )
    if not _is_allowlisted_host_or_ip(parsed.hostname):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Target host '{parsed.hostname}' is outside the authorized private/lab allowlist. "
                "Scanning public internet hosts is strictly blocked."
            ),
        )
    return cleaned


def _to_asset_out(asset: Asset) -> AssetOut:
    return AssetOut(
        id=asset.id,
        organization_id=asset.organization_id,
        hostname=asset.hostname,
        ip_address=str(asset.ip_address),
        os_family=asset.os_family,
        asset_type=asset.asset_type,
        criticality=asset.criticality,
        status=asset.status,
        ownership_confirmed=asset.ownership_confirmed,
        authorization_confirmed=asset.authorization_confirmed,
        authorized_at=asset.authorized_at,
        target_url=asset.target_url,
        authorization_notes=asset.authorization_notes,
        created_at=asset.created_at,
    )


def _to_scan_job_out(job: ScanJob, hostname: str | None = None) -> ScanJobOut:
    return ScanJobOut(
        id=job.id,
        organization_id=job.organization_id,
        asset_id=job.asset_id,
        hostname=hostname,
        tool=job.tool,
        target=job.target,
        profile=job.profile,
        status=job.status,
        authorization_status=job.authorization_status,
        findings_count=job.findings_count,
        findings_summary=job.findings_summary,
        approval_notes=job.approval_notes,
        is_synthetic=job.is_synthetic,
        started_at=job.started_at,
        completed_at=job.completed_at,
        created_at=job.created_at,
    )


def _to_vuln_detail(
    vuln: VulnerabilityFinding, hostname: str | None = None
) -> VulnerabilityFindingDetailOut:
    return VulnerabilityFindingDetailOut(
        id=vuln.id,
        organization_id=vuln.organization_id,
        asset_id=vuln.asset_id,
        scan_job_id=vuln.scan_job_id,
        hostname=hostname,
        cve_id=vuln.cve_id,
        title=vuln.title,
        description=vuln.description,
        remediation=vuln.remediation,
        port=vuln.port,
        service_name=vuln.service_name,
        package_name=vuln.package_name,
        cvss_score=vuln.cvss_score,
        severity=vuln.severity,
        status=vuln.status,
        discovered_by=vuln.discovered_by,
        is_synthetic=vuln.is_synthetic,
        discovered_at=vuln.discovered_at,
        updated_at=vuln.updated_at,
    )


def _upsert_finding(
    db: Session,
    *,
    organization_id: UUID,
    asset_id: UUID | None,
    scan_job_id: UUID | None,
    cve_id: str,
    title: str,
    description: str,
    remediation: str,
    severity: str,
    discovered_by: str,
    port: int | None = None,
    service_name: str | None = None,
    package_name: str | None = None,
    cvss_score: float | None = None,
) -> VulnerabilityFinding:
    clean_cve = cve_id.strip()[:64]
    existing = db.scalar(
        select(VulnerabilityFinding).where(
            VulnerabilityFinding.organization_id == organization_id,
            VulnerabilityFinding.asset_id == asset_id,
            VulnerabilityFinding.cve_id == clean_cve,
        )
    )
    norm_sev = normalize_severity(severity)
    if existing is None:
        row = VulnerabilityFinding(
            organization_id=organization_id,
            asset_id=asset_id,
            scan_job_id=scan_job_id,
            cve_id=clean_cve,
            title=title[:255],
            description=description,
            remediation=remediation,
            port=port,
            service_name=service_name[:120] if service_name else None,
            package_name=package_name[:255] if package_name else None,
            cvss_score=cvss_score,
            severity=norm_sev,
            status="open",
            discovered_by=discovered_by,
            is_synthetic=False,
        )
        db.add(row)
        db.flush()
        return row

    existing.scan_job_id = scan_job_id or existing.scan_job_id
    existing.title = title[:255]
    existing.description = description
    existing.remediation = remediation
    existing.severity = norm_sev
    if cvss_score is not None:
        existing.cvss_score = cvss_score
    if port is not None:
        existing.port = port
    if service_name:
        existing.service_name = service_name[:120]
    db.add(existing)
    db.flush()
    return existing


class VulnerabilityAssessmentService:
    """Enforces ownership/allowlist guardrails for asset checks and scan imports."""

    def authorize_asset(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        asset_id: UUID,
        payload: AssetAuthorizeRequest,
        ip_address: str | None = None,
    ) -> AssetOut:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == asset_id,
                Asset.organization_id == organization_id,
            )
        )
        if asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Asset not found in active organization.",
            )

        validated_url = validate_lab_target_url(payload.target_url)
        if validated_url is None and asset.target_url:
            validated_url = asset.target_url

        if payload.authorization_confirmed and not _is_allowlisted_host_or_ip(
            str(asset.ip_address)
        ):
            if not _is_allowlisted_host_or_ip(asset.hostname):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Asset IP '{asset.ip_address}' is outside private/lab allowlists "
                        "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, loopback)."
                    ),
                )

        asset.ownership_confirmed = payload.ownership_confirmed
        asset.authorization_confirmed = payload.authorization_confirmed
        asset.target_url = validated_url
        asset.authorization_notes = payload.authorization_notes
        if payload.ownership_confirmed and payload.authorization_confirmed:
            asset.authorized_by = actor_id
            asset.authorized_at = datetime.now(timezone.utc)
        else:
            asset.authorized_by = None
            asset.authorized_at = None

        db.add(asset)
        db.commit()
        db.refresh(asset)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="ASSET_ASSESSMENT_AUTHORIZATION_UPDATED",
            resource_type="asset",
            resource_id=asset.id,
            ip_address=ip_address,
            metadata={
                "ownership_confirmed": asset.ownership_confirmed,
                "authorization_confirmed": asset.authorization_confirmed,
            },
        )
        return _to_asset_out(asset)

    def request_scan(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        payload: ScanRequestCreate,
        ip_address: str | None = None,
    ) -> ScanJobOut:
        asset = db.scalar(
            select(Asset).where(
                Asset.id == payload.asset_id,
                Asset.organization_id == organization_id,
            )
        )
        if asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target asset not found in active organization.",
            )
        if not (asset.ownership_confirmed and asset.authorization_confirmed):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Asset '{asset.hostname}' lacks confirmed ownership & authorization. "
                    "An Administrator must authorize the asset before requesting checks."
                ),
            )

        target_str = asset.target_url or str(asset.ip_address)
        if asset.target_url:
            validate_lab_target_url(asset.target_url)
        elif not _is_allowlisted_host_or_ip(str(asset.ip_address)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Target IP is outside the authorized isolated lab / RFC 1918 allowlist.",
            )

        job = ScanJob(
            organization_id=organization_id,
            asset_id=asset.id,
            tool=payload.tool,
            target=target_str,
            profile=payload.profile.strip(),
            status="queued",
            authorization_status="pending_approval",
            initiated_by=actor_id,
            is_synthetic=False,
        )
        db.add(job)
        db.commit()
        db.refresh(job)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="SCAN_JOB_REQUESTED",
            resource_type="scan_job",
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"tool": job.tool, "target": job.target},
        )
        return _to_scan_job_out(job, asset.hostname)

    def approve_scan(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        scan_id: UUID,
        payload: ScanApprovalRequest,
        ip_address: str | None = None,
    ) -> ScanJobOut:
        job = db.scalar(
            select(ScanJob).where(
                ScanJob.id == scan_id,
                ScanJob.organization_id == organization_id,
            )
        )
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found in active organization.",
            )

        job.authorization_status = payload.decision
        job.approved_by = actor_id
        job.approved_at = datetime.now(timezone.utc)
        job.approval_notes = payload.approval_notes
        if payload.decision == "rejected":
            job.status = "cancelled"

        db.add(job)
        db.commit()
        db.refresh(job)

        asset_host = None
        if job.asset_id:
            asset = db.scalar(select(Asset).where(Asset.id == job.asset_id))
            asset_host = asset.hostname if asset else None

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="SCAN_JOB_DECISION",
            resource_type="scan_job",
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"decision": payload.decision, "tool": job.tool},
        )
        return _to_scan_job_out(job, asset_host)

    def execute_safe_check(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        scan_id: UUID,
        ip_address: str | None = None,
    ) -> ScanJobOut:
        """Execute approved non-destructive HTTP security header or TLS inspection."""
        job = db.scalar(
            select(ScanJob).where(
                ScanJob.id == scan_id,
                ScanJob.organization_id == organization_id,
            )
        )
        if job is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan job not found in active organization.",
            )
        if job.authorization_status != "approved":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Scan job must be approved by an Administrator before execution.",
            )
        if job.tool not in {"header_inspect", "tls_inspect"}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Direct execution restricted to read-only checks "
                    f"('header_inspect', 'tls_inspect'). "
                    f"Use Nmap XML or OWASP ZAP report import for '{job.tool}'."
                ),
            )

        asset = db.scalar(select(Asset).where(Asset.id == job.asset_id)) if job.asset_id else None
        if asset is None or not (asset.ownership_confirmed and asset.authorization_confirmed):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Associated asset is no longer authorized for assessment.",
            )

        target_url = (
            job.target
            if job.target.startswith(("http://", "https://"))
            else f"https://{job.target}"
        )
        validate_lab_target_url(target_url)

        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.add(job)
        db.flush()

        findings_created = 0
        summary_details: Dict[str, Any] = {}

        if job.tool == "header_inspect":
            try:
                with create_assessment_httpx_client(timeout=5.0) as client:
                    resp = client.get(target_url)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                required_headers = [
                    (
                        "HDR-HSTS-MISSING",
                        "strict-transport-security",
                        "Missing Strict-Transport-Security (HSTS) Header",
                        "medium",
                        5.3,
                        "Set Strict-Transport-Security max-age=31536000; includeSubDomains.",
                    ),
                    (
                        "HDR-CSP-MISSING",
                        "content-security-policy",
                        "Missing Content-Security-Policy (CSP) Header",
                        "medium",
                        5.0,
                        "Define a restrictive Content-Security-Policy to mitigate XSS attacks.",
                    ),
                    (
                        "HDR-XFO-MISSING",
                        "x-frame-options",
                        "Missing X-Frame-Options Clickjacking Protection",
                        "low",
                        3.5,
                        "Configure 'X-Frame-Options: DENY' or CSP 'frame-ancestors \"none\"'.",
                    ),
                    (
                        "HDR-XCTO-MISSING",
                        "x-content-type-options",
                        "Missing X-Content-Type-Options Header",
                        "low",
                        3.1,
                        "Add 'X-Content-Type-Options: nosniff' to prevent MIME type sniffing.",
                    ),
                ]
                missing_list: List[str] = []
                for fid, hkey, title, sev, cvss, rem in required_headers:
                    if hkey not in hdrs:
                        missing_list.append(hkey)
                        _upsert_finding(
                            db,
                            organization_id=organization_id,
                            asset_id=asset.id,
                            scan_job_id=job.id,
                            cve_id=fid,
                            title=title,
                            description=f"HTTP security header '{hkey}' absent on {target_url}.",
                            remediation=rem,
                            severity=sev,
                            discovered_by="header_inspect",
                            cvss_score=cvss,
                        )
                        findings_created += 1
                summary_details = {
                    "http_status": resp.status_code,
                    "missing_headers": missing_list,
                }
                job.status = "completed"
            except httpx.HTTPError as exc:
                summary_details = {"error": str(exc)}
                job.status = "failed"
        else:
            parsed = urlparse(target_url)
            host = parsed.hostname or ""
            port = parsed.port or 443
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=5.0) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                        proto_ver = tls_sock.version() or "unknown"
                        cert = tls_sock.getpeercert() or {}
                summary_details = {
                    "tls_version": proto_ver,
                    "subject": str(cert.get("subject", "")),
                }
                if proto_ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    _upsert_finding(
                        db,
                        organization_id=organization_id,
                        asset_id=asset.id,
                        scan_job_id=job.id,
                        cve_id="TLS-WEAK-PROTOCOL",
                        title=f"Deprecated TLS Protocol Negotiated ({proto_ver})",
                        description=f"Endpoint {host}:{port} negotiated legacy {proto_ver}.",
                        remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3 only.",
                        severity="high",
                        discovered_by="tls_inspect",
                        port=port,
                        service_name="https",
                        cvss_score=7.4,
                    )
                    findings_created += 1
                job.status = "completed"
            except (OSError, ssl.SSLError) as exc:
                _upsert_finding(
                    db,
                    organization_id=organization_id,
                    asset_id=asset.id,
                    scan_job_id=job.id,
                    cve_id="TLS-CERT-UNTRUSTED",
                    title="TLS Certificate Validation Issue or Endpoint Unreachable",
                    description=f"TLS inspection on {host}:{port} reported: {exc}",
                    remediation="Install a valid trusted CA certificate matching the server SAN.",
                    severity="medium",
                    discovered_by="tls_inspect",
                    port=port,
                    service_name="https",
                    cvss_score=5.0,
                )
                findings_created += 1
                summary_details = {"tls_check_note": str(exc)}
                job.status = "completed"

        job.findings_count = findings_created
        job.findings_summary = summary_details
        job.completed_at = datetime.now(timezone.utc)
        db.add(job)
        db.commit()
        db.refresh(job)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="SAFE_SECURITY_CHECK_EXECUTED",
            resource_type="scan_job",
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"tool": job.tool, "status": job.status, "findings": findings_created},
        )
        return _to_scan_job_out(job, asset.hostname)

    def import_nmap_xml(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        payload: ScanReportImportRequest,
        ip_address: str | None = None,
    ) -> Tuple[ScanJobOut, List[VulnerabilityFindingDetailOut]]:
        """Parse XXE-safe Nmap -oX XML report and persist port/service findings."""
        raw_upper = payload.raw_content.upper()
        if "<!DOCTYPE" in raw_upper or "<!ENTITY" in raw_upper:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="XML external entities (DOCTYPE/ENTITY) are forbidden in Nmap imports.",
            )

        try:
            root = ET.fromstring(payload.raw_content)
        except ET.ParseError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Malformed Nmap XML report: {exc}",
            ) from exc

        if root.tag != "nmaprun":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid Nmap XML root element: expected <nmaprun>.",
            )

        asset_obj = None
        if payload.asset_id is not None:
            asset_obj = db.scalar(
                select(Asset).where(
                    Asset.id == payload.asset_id,
                    Asset.organization_id == organization_id,
                )
            )
            if asset_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target asset not found in active organization.",
                )

        hosts = root.findall("host")
        target_display = payload.target_label or (
            asset_obj.hostname if asset_obj else "nmap-imported-host"
        )
        job = ScanJob(
            organization_id=organization_id,
            asset_id=asset_obj.id if asset_obj else None,
            tool="nmap",
            target=target_display[:255],
            profile="nmap_xml_import",
            status="completed",
            authorization_status="approved",
            initiated_by=actor_id,
            approved_by=actor_id,
            approved_at=datetime.now(timezone.utc),
            approval_notes="Offline Nmap XML report import",
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            is_synthetic=False,
        )
        db.add(job)
        db.flush()

        saved_findings: List[VulnerabilityFindingDetailOut] = []
        open_ports: List[int] = []

        for host_el in hosts:
            addr_el = host_el.find("address")
            host_ip = addr_el.get("addr") if addr_el is not None else None
            for port_el in host_el.findall("./ports/port"):
                state_el = port_el.find("state")
                if state_el is not None and state_el.get("state") != "open":
                    continue
                port_num = int(port_el.get("portid") or 0)
                open_ports.append(port_num)
                proto = port_el.get("protocol") or "tcp"
                svc_el = port_el.find("service")
                svc_name = svc_el.get("name") if svc_el is not None else "unknown"
                product = svc_el.get("product") if svc_el is not None else ""
                version = svc_el.get("version") if svc_el is not None else ""
                pkg_label = f"{svc_name} {product} {version}".strip()

                sev = "high" if port_num in {21, 23, 445, 3389, 5900} else "low"
                if port_num in {22, 80, 443, 8080, 5432}:
                    sev = "medium"

                cve_ref = f"NMAP-{proto.upper()}-{port_num}"
                rem = (
                    f"Verify business need for open port {port_num}/{proto} ({svc_name}); "
                    "restrict access to authorized lab/management subnets via ufw/firewall."
                )
                vuln = _upsert_finding(
                    db,
                    organization_id=organization_id,
                    asset_id=asset_obj.id if asset_obj else None,
                    scan_job_id=job.id,
                    cve_id=cve_ref,
                    title=f"Exposed Service Port {port_num}/{proto} ({svc_name})",
                    description=(
                        f"Nmap discovered open {port_num}/{proto} on "
                        f"{host_ip or target_display} running {pkg_label}."
                    ),
                    remediation=rem,
                    severity=sev,
                    discovered_by="nmap",
                    port=port_num,
                    service_name=svc_name,
                    package_name=pkg_label or None,
                    cvss_score=7.5 if sev == "high" else (5.0 if sev == "medium" else 2.5),
                )
                saved_findings.append(
                    _to_vuln_detail(vuln, asset_obj.hostname if asset_obj else host_ip)
                )

        job.findings_count = len(saved_findings)
        job.findings_summary = {"open_ports": open_ports[:50], "hosts_parsed": len(hosts)}
        db.add(job)
        db.commit()
        db.refresh(job)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="NMAP_REPORT_IMPORTED",
            resource_type="scan_job",
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"findings_count": len(saved_findings), "hosts": len(hosts)},
        )
        return _to_scan_job_out(job, asset_obj.hostname if asset_obj else None), saved_findings

    def import_zap_report(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        payload: ScanReportImportRequest,
        ip_address: str | None = None,
    ) -> Tuple[ScanJobOut, List[VulnerabilityFindingDetailOut]]:
        """Parse OWASP ZAP JSON report and persist classified web vulnerabilities."""
        stripped = payload.raw_content.strip()
        if not stripped.startswith("{"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid OWASP ZAP report: expected JSON format with 'site' alerts array.",
            )
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Malformed OWASP ZAP JSON: {exc}",
            ) from exc

        sites = doc.get("site")
        if not isinstance(sites, list) or not sites:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid OWASP ZAP JSON: missing non-empty 'site' list.",
            )

        asset_obj = None
        if payload.asset_id is not None:
            asset_obj = db.scalar(
                select(Asset).where(
                    Asset.id == payload.asset_id,
                    Asset.organization_id == organization_id,
                )
            )
            if asset_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target asset not found in active organization.",
                )

        first_site_name = str((sites[0] or {}).get("@name") or payload.target_label or "zap-target")
        job = ScanJob(
            organization_id=organization_id,
            asset_id=asset_obj.id if asset_obj else None,
            tool="owasp_zap",
            target=first_site_name[:255],
            profile="zap_json_import",
            status="completed",
            authorization_status="approved",
            initiated_by=actor_id,
            approved_by=actor_id,
            approved_at=datetime.now(timezone.utc),
            approval_notes="Offline OWASP ZAP JSON report import",
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            is_synthetic=False,
        )
        db.add(job)
        db.flush()

        risk_map = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}
        cvss_map = {"info": 0.0, "low": 3.1, "medium": 5.8, "high": 7.8, "critical": 9.3}
        saved_findings: List[VulnerabilityFindingDetailOut] = []

        for site in sites:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts") or []:
                if not isinstance(alert, dict):
                    continue
                plugin_id = str(
                    alert.get("pluginid") or alert.get("alertRef") or len(saved_findings) + 1
                )
                name = str(alert.get("name") or alert.get("alert") or "OWASP ZAP Finding")
                risk_code = str(alert.get("riskcode") or "")
                sev = risk_map.get(risk_code) or normalize_severity(alert.get("riskdesc"))
                desc = str(alert.get("desc") or name)
                sol = str(
                    alert.get("solution") or "Apply OWASP ASVS input/output security controls."
                )
                cwe = alert.get("cweid")
                finding_id = f"ZAP-{plugin_id}" if not cwe else f"ZAP-{plugin_id}-CWE{cwe}"
                vuln = _upsert_finding(
                    db,
                    organization_id=organization_id,
                    asset_id=asset_obj.id if asset_obj else None,
                    scan_job_id=job.id,
                    cve_id=finding_id,
                    title=name,
                    description=desc[:2000],
                    remediation=sol[:2000],
                    severity=sev,
                    discovered_by="owasp_zap",
                    service_name="http",
                    package_name=f"CWE-{cwe}" if cwe else "web-app",
                    cvss_score=cvss_map.get(sev, 5.0),
                )
                saved_findings.append(
                    _to_vuln_detail(vuln, asset_obj.hostname if asset_obj else first_site_name)
                )

        job.findings_count = len(saved_findings)
        job.findings_summary = {"sites_parsed": len(sites)}
        db.add(job)
        db.commit()
        db.refresh(job)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="OWASP_ZAP_REPORT_IMPORTED",
            resource_type="scan_job",
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"findings_count": len(saved_findings)},
        )
        return _to_scan_job_out(job, asset_obj.hostname if asset_obj else None), saved_findings

    def update_vulnerability(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        vuln_id: UUID,
        payload: VulnerabilityUpdateRequest,
        ip_address: str | None = None,
    ) -> VulnerabilityFindingDetailOut:
        row = db.scalar(
            select(VulnerabilityFinding).where(
                VulnerabilityFinding.id == vuln_id,
                VulnerabilityFinding.organization_id == organization_id,
            )
        )
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Vulnerability finding not found in active organization.",
            )
        row.status = payload.status
        if payload.remediation is not None:
            row.remediation = payload.remediation.strip()
        db.add(row)
        db.commit()
        db.refresh(row)

        hostname = None
        if row.asset_id:
            asset = db.scalar(select(Asset).where(Asset.id == row.asset_id))
            hostname = asset.hostname if asset else None

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="VULNERABILITY_STATUS_UPDATED",
            resource_type="vulnerability_finding",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"cve_id": row.cve_id, "status": row.status},
        )
        return _to_vuln_detail(row, hostname)

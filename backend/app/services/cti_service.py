"""Server-side Cyber Threat Intelligence adapters (VirusTotal, AbuseIPDB, NVD, MITRE)."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import quote
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.soc import ThreatIndicator, ThreatIntelLookup
from app.schemas.phase9 import (
    CtiLookupRequest,
    CtiLookupResponse,
    CtiProvider,
    CtiProviderResultOut,
    IndicatorType,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorOut,
    ThreatIndicatorUpdateRequest,
)
from app.services.audit_service import record_audit_event
from app.services.mitre_catalog import infer_mitre_mapping

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

APPROVED_PROVIDER_HOSTS = {
    "virustotal": "https://www.virustotal.com/api/v3",
    "abuseipdb": "https://api.abuseipdb.com/api/v2",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
}

CACHE_TTL_MINUTES = 15


def create_cti_httpx_client(timeout: float = 10.0) -> httpx.Client:
    """Create strict TLS HTTP client for external CTI lookups (easy to mock in tests)."""
    return httpx.Client(verify=True, timeout=timeout, follow_redirects=False)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_cti_indicator(value: str, indicator_type: IndicatorType) -> str:
    """Validate and canonicalize IOC or CVE syntax; reject malformed/injection inputs."""
    cleaned = value.strip()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Indicator value cannot be empty.",
        )

    if indicator_type in {"ipv4", "ipv6"}:
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid IP address '{cleaned}'.",
            ) from exc
        if indicator_type == "ipv4" and ip_obj.version != 4:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"'{cleaned}' is not a valid IPv4 address.",
            )
        if indicator_type == "ipv6" and ip_obj.version != 6:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"'{cleaned}' is not a valid IPv6 address.",
            )
        return str(ip_obj)

    if indicator_type == "domain":
        lowered = cleaned.lower().rstrip(".")
        if not DOMAIN_RE.match(lowered):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid domain hostname '{cleaned}'. Supply bare domain only.",
            )
        return lowered

    if indicator_type == "sha256":
        if not SHA256_RE.match(cleaned):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid SHA-256 hash: expected exactly 64 hexadecimal characters.",
            )
        return cleaned.lower()

    if indicator_type == "cve":
        if not CVE_RE.match(cleaned):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid CVE identifier format. Expected CVE-YYYY-NNNN.",
            )
        return cleaned.upper()

    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=f"Unsupported indicator_type '{indicator_type}'.",
    )


def _default_providers_for_type(indicator_type: IndicatorType) -> List[CtiProvider]:
    if indicator_type in {"ipv4", "ipv6"}:
        return ["virustotal", "abuseipdb"]
    if indicator_type in {"domain", "sha256"}:
        return ["virustotal"]
    if indicator_type == "cve":
        return ["nvd", "mitre_attack"]
    return ["virustotal"]


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "info"


class CtiService:
    """Threat Intelligence lookup orchestration with caching, rate-limit guards, and IOC storage."""

    def _query_virustotal(
        self, indicator_value: str, indicator_type: IndicatorType, settings: Settings
    ) -> Dict[str, Any]:
        api_key = (settings.VIRUSTOTAL_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "unconfigured",
                "risk_score": None,
                "severity": None,
                "source_attribution": "VirusTotal v3 API (unconfigured)",
                "summary": (
                    "VIRUSTOTAL_API_KEY is not configured on backend. No external query sent."
                ),
                "raw_summary": {},
            }

        path_segment = {
            "ipv4": "ip_addresses",
            "ipv6": "ip_addresses",
            "domain": "domains",
            "sha256": "files",
        }.get(indicator_type)
        if path_segment is None:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "VirusTotal v3 API",
                "summary": f"VirusTotal does not support '{indicator_type}' reputation lookups.",
                "raw_summary": {},
            }

        base_vt = APPROVED_PROVIDER_HOSTS["virustotal"]
        url = f"{base_vt}/{path_segment}/{quote(indicator_value, safe='')}"
        try:
            with create_cti_httpx_client() as client:
                resp = client.get(url, headers={"x-apikey": api_key, "Accept": "application/json"})
        except httpx.HTTPError as exc:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "VirusTotal v3 API",
                "summary": f"VirusTotal network error: {exc}",
                "raw_summary": {},
            }

        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After", "60")
            return {
                "status": "rate_limited",
                "risk_score": None,
                "severity": None,
                "source_attribution": "VirusTotal v3 API",
                "summary": f"VirusTotal API rate limit reached (Retry-After: {retry_after}s).",
                "raw_summary": {"status_code": 429, "retry_after": retry_after},
            }
        if resp.status_code == 404:
            return {
                "status": "not_found",
                "risk_score": 0.0,
                "severity": "info",
                "source_attribution": "VirusTotal v3 API",
                "summary": (
                    f"No existing VirusTotal intelligence record found for {indicator_value}."
                ),
                "raw_summary": {"status_code": 404},
            }
        if resp.status_code >= 400:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "VirusTotal v3 API",
                "summary": f"VirusTotal API returned HTTP {resp.status_code}.",
                "raw_summary": {"status_code": resp.status_code},
            }

        payload = resp.json() if resp.text.strip().startswith("{") else {}
        attrs = ((payload.get("data") or {}).get("attributes")) or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = max(malicious + suspicious + harmless + undetected, 1)
        risk_score = round(
            min(100.0, ((malicious * 1.0 + suspicious * 0.5) / total) * 100.0 * 3.0), 1
        )
        if malicious >= 5:
            risk_score = max(risk_score, 85.0)
        status_str = "hit" if (malicious > 0 or suspicious > 0) else "clean"

        return {
            "status": status_str,
            "risk_score": risk_score,
            "severity": _severity_from_score(risk_score),
            "source_attribution": "VirusTotal v3 API",
            "summary": (
                f"VirusTotal detections: {malicious} malicious, {suspicious} suspicious "
                f"across {total} engines (reputation={attrs.get('reputation', 0)})."
            ),
            "raw_summary": {
                "last_analysis_stats": stats,
                "reputation": attrs.get("reputation"),
                "country": attrs.get("country"),
                "as_owner": attrs.get("as_owner"),
            },
        }

    def _query_abuseipdb(
        self, indicator_value: str, indicator_type: IndicatorType, settings: Settings
    ) -> Dict[str, Any]:
        api_key = (settings.ABUSEIPDB_API_KEY or "").strip()
        if not api_key:
            return {
                "status": "unconfigured",
                "risk_score": None,
                "severity": None,
                "source_attribution": "AbuseIPDB v2 API (unconfigured)",
                "summary": (
                    "ABUSEIPDB_API_KEY is not configured on backend. No external query sent."
                ),
                "raw_summary": {},
            }

        if indicator_type not in {"ipv4", "ipv6"}:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "AbuseIPDB v2 API",
                "summary": "AbuseIPDB supports only IPv4 and IPv6 reputation queries.",
                "raw_summary": {},
            }

        url = f"{APPROVED_PROVIDER_HOSTS['abuseipdb']}/check"
        try:
            with create_cti_httpx_client() as client:
                resp = client.get(
                    url,
                    params={"ipAddress": indicator_value, "maxAgeInDays": "90"},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "AbuseIPDB v2 API",
                "summary": f"AbuseIPDB network error: {exc}",
                "raw_summary": {},
            }

        if resp.status_code == 429:
            retry_after = resp.headers.get("Retry-After", "60")
            return {
                "status": "rate_limited",
                "risk_score": None,
                "severity": None,
                "source_attribution": "AbuseIPDB v2 API",
                "summary": f"AbuseIPDB rate limit reached (Retry-After: {retry_after}s).",
                "raw_summary": {"status_code": 429, "retry_after": retry_after},
            }
        if resp.status_code >= 400:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "AbuseIPDB v2 API",
                "summary": f"AbuseIPDB API returned HTTP {resp.status_code}.",
                "raw_summary": {"status_code": resp.status_code},
            }

        data = (resp.json().get("data") or {}) if resp.text.strip().startswith("{") else {}
        score = float(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        status_str = "hit" if score >= 25 or reports > 0 else "clean"
        return {
            "status": status_str,
            "risk_score": score,
            "severity": _severity_from_score(score),
            "source_attribution": "AbuseIPDB v2 API",
            "summary": (
                f"AbuseIPDB confidence {int(score)}/100 across {reports} reports "
                f"(ISP: {data.get('isp') or 'unknown'}, "
                f"country: {data.get('countryCode') or 'n/a'})."
            ),
            "raw_summary": {
                "abuseConfidenceScore": score,
                "totalReports": reports,
                "countryCode": data.get("countryCode"),
                "isp": data.get("isp"),
                "usageType": data.get("usageType"),
                "isWhitelisted": data.get("isWhitelisted"),
            },
        }

    def _query_nvd_cve(self, cve_id: str, settings: Settings) -> Dict[str, Any]:
        api_key = (settings.NVD_API_KEY or "").strip()
        headers = {"Accept": "application/json"}
        if api_key:
            headers["apiKey"] = api_key

        url = APPROVED_PROVIDER_HOSTS["nvd"]
        try:
            with create_cti_httpx_client() as client:
                resp = client.get(url, params={"cveId": cve_id}, headers=headers)
        except httpx.HTTPError as exc:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "NIST NVD CVE API v2.0",
                "summary": f"NVD network error: {exc}",
                "raw_summary": {},
            }

        if resp.status_code == 429 or resp.status_code == 403 and "rate" in resp.text.lower():
            return {
                "status": "rate_limited",
                "risk_score": None,
                "severity": None,
                "source_attribution": "NIST NVD CVE API v2.0",
                "summary": "NVD CVE API rate limit reached; retry shortly.",
                "raw_summary": {"status_code": resp.status_code},
            }
        if resp.status_code >= 400:
            return {
                "status": "error",
                "risk_score": None,
                "severity": None,
                "source_attribution": "NIST NVD CVE API v2.0",
                "summary": f"NVD API returned HTTP {resp.status_code}.",
                "raw_summary": {"status_code": resp.status_code},
            }

        payload = resp.json() if resp.text.strip().startswith("{") else {}
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return {
                "status": "not_found",
                "risk_score": None,
                "severity": "info",
                "source_attribution": "NIST NVD CVE API v2.0",
                "summary": f"CVE {cve_id} was not found in NVD v2.0.",
                "raw_summary": {},
            }

        cve_obj = (vulns[0] or {}).get("cve") or {}
        descs = cve_obj.get("descriptions") or []
        en_desc = next(
            (d.get("value") for d in descs if isinstance(d, dict) and d.get("lang") == "en"),
            "No English description returned.",
        )

        metrics = cve_obj.get("metrics") or {}
        cvss_score: float | None = None
        cvss_sev: str = "medium"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if isinstance(arr, list) and arr:
                cvss_data = (arr[0] or {}).get("cvssData") or {}
                if cvss_data.get("baseScore") is not None:
                    cvss_score = float(cvss_data["baseScore"])
                    cvss_sev = str(
                        (arr[0] or {}).get("baseSeverity")
                        or cvss_data.get("baseSeverity")
                        or "medium"
                    ).lower()
                    break

        return {
            "status": "hit",
            "risk_score": round(cvss_score * 10.0, 1) if cvss_score is not None else None,
            "severity": cvss_sev
            if cvss_sev in {"info", "low", "medium", "high", "critical"}
            else "medium",
            "source_attribution": "NIST NVD CVE API v2.0",
            "summary": (
                f"{cve_id} (CVSS {cvss_score if cvss_score is not None else 'N/A'}): "
                f"{str(en_desc)[:260]}"
            ),
            "raw_summary": {
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "cvss_severity": cvss_sev,
                "published": cve_obj.get("published"),
                "description": en_desc,
            },
        }

    def lookup_indicator(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        settings: Settings,
        payload: CtiLookupRequest,
        ip_address: str | None = None,
    ) -> CtiLookupResponse:
        """Execute validated external CTI lookup with response caching & DB audit history."""
        canonical_val = validate_cti_indicator(payload.indicator_value, payload.indicator_type)
        providers = payload.providers or _default_providers_for_type(payload.indicator_type)
        now_utc = datetime.now(timezone.utc)
        tactic, technique = infer_mitre_mapping(payload.category)

        results: List[CtiProviderResultOut] = []
        for provider in providers:
            cached_row = None
            if not payload.force_refresh:
                cached_row = db.scalar(
                    select(ThreatIntelLookup)
                    .where(
                        ThreatIntelLookup.organization_id == organization_id,
                        ThreatIntelLookup.provider == provider,
                        ThreatIntelLookup.indicator_type == payload.indicator_type,
                        ThreatIntelLookup.indicator_value == canonical_val,
                        ThreatIntelLookup.status.in_(["hit", "clean", "not_found"]),
                    )
                    .order_by(ThreatIntelLookup.created_at.desc())
                    .limit(1)
                )
                cached_until_dt = _as_utc(cached_row.cached_until) if cached_row else None
                if cached_row is not None and cached_until_dt and cached_until_dt > now_utc:
                    results.append(
                        CtiProviderResultOut(
                            id=cached_row.id,
                            provider=provider,
                            indicator_value=canonical_val,
                            indicator_type=payload.indicator_type,
                            status=cached_row.status,  # type: ignore[arg-type]
                            risk_score=cached_row.risk_score,
                            severity=cached_row.severity,
                            source_attribution=cached_row.source_attribution or provider,
                            mitre_tactic=cached_row.mitre_tactic,
                            mitre_technique=cached_row.mitre_technique,
                            summary=cached_row.summary or "",
                            from_cache=True,
                            cached_until=cached_until_dt,
                            last_updated_at=_as_utc(cached_row.created_at) or now_utc,
                            raw_summary=cached_row.raw_summary,
                        )
                    )
                    continue

            if provider == "virustotal":
                outcome = self._query_virustotal(canonical_val, payload.indicator_type, settings)
            elif provider == "abuseipdb":
                outcome = self._query_abuseipdb(canonical_val, payload.indicator_type, settings)
            elif provider == "nvd":
                outcome = self._query_nvd_cve(canonical_val, settings)
            else:
                outcome = {
                    "status": "hit",
                    "risk_score": None,
                    "severity": "medium",
                    "source_attribution": "MITRE ATT&CK Catalog",
                    "summary": (
                        f"Mapped indicator category '{payload.category}' -> {tactic} ({technique})."
                    ),
                    "raw_summary": {"tactic": tactic, "technique_id": technique},
                }

            cache_exp = (
                now_utc + timedelta(minutes=CACHE_TTL_MINUTES)
                if outcome["status"] in {"hit", "clean", "not_found"}
                else None
            )
            lookup_row = ThreatIntelLookup(
                organization_id=organization_id,
                indicator_value=canonical_val,
                indicator_type=payload.indicator_type,
                provider=provider,
                status=outcome["status"],
                risk_score=outcome["risk_score"],
                severity=outcome["severity"],
                source_attribution=outcome["source_attribution"],
                mitre_tactic=tactic,
                mitre_technique=technique,
                summary=outcome["summary"],
                raw_summary=outcome["raw_summary"],
                cached_until=cache_exp,
                is_synthetic=False,
                looked_up_by=actor_id,
            )
            db.add(lookup_row)
            db.flush()

            results.append(
                CtiProviderResultOut(
                    id=lookup_row.id,
                    provider=provider,
                    indicator_value=canonical_val,
                    indicator_type=payload.indicator_type,
                    status=lookup_row.status,  # type: ignore[arg-type]
                    risk_score=lookup_row.risk_score,
                    severity=lookup_row.severity,
                    source_attribution=lookup_row.source_attribution or provider,
                    mitre_tactic=lookup_row.mitre_tactic,
                    mitre_technique=lookup_row.mitre_technique,
                    summary=lookup_row.summary or "",
                    from_cache=False,
                    cached_until=cache_exp,
                    last_updated_at=now_utc,
                    raw_summary=lookup_row.raw_summary,
                )
            )

        saved_ioc_id: UUID | None = None
        if payload.save_as_ioc and payload.indicator_type != "cve":
            valid_scores = [r.risk_score for r in results if r.risk_score is not None]
            agg_conf = int(round(max(valid_scores))) if valid_scores else 50
            existing_ioc = db.scalar(
                select(ThreatIndicator).where(
                    ThreatIndicator.organization_id == organization_id,
                    ThreatIndicator.indicator_type == payload.indicator_type,
                    ThreatIndicator.indicator_value == canonical_val,
                )
            )
            best_summary = " | ".join(r.summary for r in results if r.summary)[:900]
            if existing_ioc is None:
                existing_ioc = ThreatIndicator(
                    organization_id=organization_id,
                    indicator_value=canonical_val,
                    indicator_type=payload.indicator_type,
                    category=payload.category,
                    confidence=max(0, min(100, agg_conf)),
                    source=",".join(r.provider for r in results),
                    mitre_tactic=tactic,
                    mitre_technique=technique,
                    summary=best_summary,
                    enrichment_data={"providers": [r.provider for r in results]},
                    is_active=True,
                    is_synthetic=False,
                    last_checked_at=now_utc,
                )
                db.add(existing_ioc)
                db.flush()
            else:
                existing_ioc.confidence = max(0, min(100, agg_conf))
                existing_ioc.summary = best_summary
                existing_ioc.last_checked_at = now_utc
                existing_ioc.last_seen_at = now_utc
                db.add(existing_ioc)
                db.flush()
            saved_ioc_id = existing_ioc.id

        db.commit()
        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="CTI_LOOKUP_EXECUTED",
            resource_type="threat_intel_lookup",
            resource_id=saved_ioc_id,
            ip_address=ip_address,
            metadata={
                "indicator_type": payload.indicator_type,
                "providers": [r.provider for r in results],
                "statuses": [r.status for r in results],
            },
        )
        return CtiLookupResponse(
            indicator_value=canonical_val,
            indicator_type=payload.indicator_type,
            results=results,
            saved_ioc_id=saved_ioc_id,
        )

    def create_ioc(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        payload: ThreatIndicatorCreateRequest,
        ip_address: str | None = None,
    ) -> ThreatIndicatorOut:
        val = payload.indicator_value.strip()
        if payload.indicator_type in {"ipv4", "ipv6", "domain", "sha256"}:
            val = validate_cti_indicator(val, payload.indicator_type)  # type: ignore[arg-type]
        tactic = payload.mitre_tactic
        tech = payload.mitre_technique
        if not tactic or not tech:
            inferred_tactic, inferred_tech = infer_mitre_mapping(payload.category)
            tactic = tactic or inferred_tactic
            tech = tech or inferred_tech

        existing = db.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == organization_id,
                ThreatIndicator.indicator_type == payload.indicator_type,
                ThreatIndicator.indicator_value == val,
            )
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="IOC already exists in this organization.",
            )

        now_utc = datetime.now(timezone.utc)
        row = ThreatIndicator(
            organization_id=organization_id,
            indicator_value=val,
            indicator_type=payload.indicator_type,
            category=payload.category.strip(),
            confidence=payload.confidence,
            threat_actor=payload.threat_actor,
            source=payload.source.strip(),
            mitre_tactic=tactic,
            mitre_technique=tech,
            summary=payload.summary,
            is_active=True,
            is_synthetic=False,
            last_checked_at=now_utc,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="IOC_CREATED",
            resource_type="threat_indicator",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"indicator_type": row.indicator_type, "category": row.category},
        )
        return ThreatIndicatorOut(
            id=row.id,
            organization_id=row.organization_id,
            indicator_value=row.indicator_value,
            indicator_type=row.indicator_type,
            category=row.category,
            confidence=row.confidence,
            threat_actor=row.threat_actor,
            source=row.source,
            mitre_tactic=row.mitre_tactic,
            mitre_technique=row.mitre_technique,
            summary=row.summary,
            enrichment_data=row.enrichment_data,
            is_active=row.is_active,
            is_synthetic=row.is_synthetic,
            last_checked_at=row.last_checked_at,
            first_seen_at=row.first_seen_at,
            last_seen_at=row.last_seen_at,
        )

    def update_ioc(
        self,
        db: Session,
        *,
        organization_id: UUID,
        actor_id: UUID,
        ioc_id: UUID,
        payload: ThreatIndicatorUpdateRequest,
        ip_address: str | None = None,
    ) -> ThreatIndicatorOut:
        row = db.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.id == ioc_id,
                ThreatIndicator.organization_id == organization_id,
            )
        )
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="IOC not found in active organization.",
            )
        if payload.category is not None:
            row.category = payload.category.strip()
        if payload.confidence is not None:
            row.confidence = payload.confidence
        if payload.threat_actor is not None:
            row.threat_actor = payload.threat_actor
        if payload.mitre_tactic is not None:
            row.mitre_tactic = payload.mitre_tactic
        if payload.mitre_technique is not None:
            row.mitre_technique = payload.mitre_technique
        if payload.is_active is not None:
            row.is_active = payload.is_active
        row.last_seen_at = datetime.now(timezone.utc)
        db.add(row)
        db.commit()
        db.refresh(row)

        record_audit_event(
            db,
            organization_id=organization_id,
            actor_id=actor_id,
            action="IOC_UPDATED",
            resource_type="threat_indicator",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"is_active": row.is_active, "confidence": row.confidence},
        )
        return ThreatIndicatorOut(
            id=row.id,
            organization_id=row.organization_id,
            indicator_value=row.indicator_value,
            indicator_type=row.indicator_type,
            category=row.category,
            confidence=row.confidence,
            threat_actor=row.threat_actor,
            source=row.source,
            mitre_tactic=row.mitre_tactic,
            mitre_technique=row.mitre_technique,
            summary=row.summary,
            enrichment_data=row.enrichment_data,
            is_active=row.is_active,
            is_synthetic=row.is_synthetic,
            last_checked_at=row.last_checked_at,
            first_seen_at=row.first_seen_at,
            last_seen_at=row.last_seen_at,
        )

    def search_nvd_cves(self, query: str, settings: Settings) -> Dict[str, Any]:
        """Search NVD v2.0 by CVE ID or keyword; never fabricates results on failure."""
        cleaned = query.strip()
        if not cleaned or len(cleaned) < 3:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Provide a valid CVE ID or search keyword (at least 3 characters).",
            )

        if CVE_RE.match(cleaned):
            single = self._query_nvd_cve(cleaned.upper(), settings)
            return {
                "status": single["status"],
                "message": single["summary"],
                "items": [single["raw_summary"]] if single["status"] == "hit" else [],
            }

        api_key = (settings.NVD_API_KEY or "").strip()
        headers = {"Accept": "application/json"}
        if api_key:
            headers["apiKey"] = api_key

        try:
            with create_cti_httpx_client() as client:
                resp = client.get(
                    APPROVED_PROVIDER_HOSTS["nvd"],
                    params={"keywordSearch": cleaned[:120], "resultsPerPage": 10},
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            return {"status": "error", "message": f"NVD search network error: {exc}", "items": []}

        if resp.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "NVD CVE API rate limit reached; retry shortly.",
                "items": [],
            }
        if resp.status_code >= 400:
            return {
                "status": "error",
                "message": f"NVD CVE API returned HTTP {resp.status_code}.",
                "items": [],
            }

        data = resp.json() if resp.text.strip().startswith("{") else {}
        items: List[Dict[str, Any]] = []
        for entry in data.get("vulnerabilities") or []:
            cve_obj = (entry or {}).get("cve") or {}
            cid = cve_obj.get("id")
            descs = cve_obj.get("descriptions") or []
            desc = next(
                (d.get("value") for d in descs if isinstance(d, dict) and d.get("lang") == "en"),
                "",
            )
            metrics = cve_obj.get("metrics") or {}
            score = None
            sev = "medium"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                arr = metrics.get(key)
                if isinstance(arr, list) and arr:
                    cvss_data = (arr[0] or {}).get("cvssData") or {}
                    if cvss_data.get("baseScore") is not None:
                        score = float(cvss_data["baseScore"])
                        sev = str(
                            (arr[0] or {}).get("baseSeverity")
                            or cvss_data.get("baseSeverity")
                            or "medium"
                        ).lower()
                        break
            items.append(
                {
                    "cve_id": cid,
                    "cvss_score": score,
                    "cvss_severity": sev,
                    "published": cve_obj.get("published"),
                    "description": str(desc)[:400],
                }
            )
        return {
            "status": "hit" if items else "not_found",
            "message": f"Returned {len(items)} CVEs from NIST NVD API v2.0.",
            "items": items,
        }

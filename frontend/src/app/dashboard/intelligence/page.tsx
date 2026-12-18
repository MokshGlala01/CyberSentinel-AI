"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Database,
  FlaskConical,
  Globe,
  History,
  Plus,
  RefreshCw,
  Search,
  Shield,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  DEMO_CTI_HISTORY,
  DEMO_CTI_IOCS,
  DEMO_MITRE_MATRIX,
} from "@/data/phase9-demo-data";
import {
  createIocApi,
  fetchCtiHistoryApi,
  fetchIocsApi,
  fetchMitreMatrixApi,
  lookupCtiIndicatorApi,
  searchNvdCvesApi,
  updateIocApi,
  type CtiIndicatorType,
  type CtiProviderResultRecord,
  type MitreTechniqueRecord,
  type ThreatIndicatorRecord,
} from "@/lib/api";

export default function IntelligencePage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [indicatorVal, setIndicatorVal] = useState("198.51.100.44");
  const [indicatorType, setIndicatorType] = useState<CtiIndicatorType>("ipv4");
  const [category, setCategory] = useState("scanner_ip");
  const [saveAsIoc, setSaveAsIoc] = useState(true);
  const [lookupResults, setLookupResults] = useState<CtiProviderResultRecord[]>([]);

  const [cveQuery, setCveQuery] = useState("CVE-2024-6387");
  const [cveResults, setCveResults] = useState<
    Array<{
      cve_id: string;
      cvss_score: number | null;
      cvss_severity: string;
      description: string;
    }>
  >([]);

  const [iocs, setIocs] = useState<ThreatIndicatorRecord[]>(DEMO_CTI_IOCS);
  const [history, setHistory] = useState<CtiProviderResultRecord[]>(DEMO_CTI_HISTORY);
  const [mitreMatrix, setMitreMatrix] =
    useState<MitreTechniqueRecord[]>(DEMO_MITRE_MATRIX);
  const [iocFilter, setIocFilter] = useState("all");
  const [newIocVal, setNewIocVal] = useState("");
  const [newIocType, setNewIocType] = useState<"ipv4" | "domain" | "sha256">("ipv4");
  const [newIocCat, setNewIocCat] = useState("malicious_host");
  const [busy, setBusy] = useState<string | null>(null);

  const canWrite =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setIocs(DEMO_CTI_IOCS);
      setHistory(DEMO_CTI_HISTORY);
      setMitreMatrix(DEMO_MITRE_MATRIX);
      return;
    }
    const [iocsRes, histRes, mitreRes] = await Promise.all([
      fetchIocsApi(accessToken, activeOrgId, "live"),
      fetchCtiHistoryApi(accessToken, activeOrgId, "live"),
      fetchMitreMatrixApi(accessToken, activeOrgId, "live"),
    ]);
    if (iocsRes.ok && iocsRes.data) setIocs(iocsRes.data);
    if (histRes.ok && histRes.data) setHistory(histRes.data);
    if (mitreRes.ok && mitreRes.data) setMitreMatrix(mitreRes.data);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const handleLookup = async (forceRefresh: boolean = false) => {
    if (!indicatorVal.trim()) {
      toast.error("Enter an IP, domain, SHA-256 hash, or CVE ID.");
      return;
    }
    if (isDemoMode || !accessToken) {
      setLookupResults(DEMO_CTI_HISTORY);
      toast.success("Loaded Threat Intelligence preview results (Demo Mode).");
      return;
    }
    setBusy("lookup");
    const res = await lookupCtiIndicatorApi(
      accessToken,
      {
        indicator_value: indicatorVal.trim(),
        indicator_type: indicatorType,
        force_refresh: forceRefresh,
        save_as_ioc: saveAsIoc,
        category,
      },
      activeOrgId
    );
    setBusy(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "CTI lookup validation failed");
      return;
    }
    setLookupResults(res.data.results);
    const limited = res.data.results.some((r) => r.status === "rate_limited");
    const unconf = res.data.results.some((r) => r.status === "unconfigured");
    if (limited) {
      toast.warning("A provider reported HTTP 429 rate limiting.");
    } else if (unconf) {
      toast.info("One or more provider API keys are unconfigured in backend/.env.");
    } else {
      toast.success(`Completed CTI lookup for ${res.data.indicator_value}`);
    }
    await loadAll();
  };

  const handleSearchCve = async () => {
    if (!cveQuery.trim()) return;
    if (isDemoMode || !accessToken) {
      setCveResults([
        {
          cve_id: "CVE-2024-6387",
          cvss_score: 8.1,
          cvss_severity: "high",
          description:
            "OpenSSH Server regreSSHion unauthenticated RCE race condition (Demo Preview).",
        },
      ]);
      toast.success("Loaded NVD CVE preview (Demo Mode).");
      return;
    }
    setBusy("cve");
    const res = await searchNvdCvesApi(accessToken, cveQuery.trim(), activeOrgId);
    setBusy(null);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "CVE search failed");
      return;
    }
    setCveResults(res.data.items);
    if (res.data.status === "rate_limited") {
      toast.warning(res.data.message);
    } else {
      toast.success(res.data.message);
    }
  };

  const handleCreateIoc = async () => {
    if (!newIocVal.trim()) {
      toast.error("Provide an IOC indicator value.");
      return;
    }
    if (isDemoMode || !accessToken) {
      toast.success(`Added '${newIocVal}' preview IOC (Demo Mode).`);
      setNewIocVal("");
      return;
    }
    setBusy("add-ioc");
    const res = await createIocApi(
      accessToken,
      {
        indicator_value: newIocVal.trim(),
        indicator_type: newIocType,
        category: newIocCat,
        confidence: 80,
      },
      activeOrgId
    );
    setBusy(null);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to create IOC");
      return;
    }
    setNewIocVal("");
    toast.success("Saved Threat Indicator (IOC).");
    await loadAll();
  };

  const handleToggleIocActive = async (ioc: ThreatIndicatorRecord) => {
    if (isDemoMode || !accessToken) {
      setIocs((prev) =>
        prev.map((row) =>
          row.id === ioc.id ? { ...row, is_active: !row.is_active } : row
        )
      );
      toast.info("Updated IOC status in Demo Mode.");
      return;
    }
    const res = await updateIocApi(
      accessToken,
      ioc.id,
      { is_active: !ioc.is_active },
      activeOrgId
    );
    if (!res.ok) {
      toast.error(res.error ?? "Failed to update IOC");
      return;
    }
    await loadAll();
  };

  const filteredIocs =
    iocFilter === "all" ? iocs : iocs.filter((i) => i.category === iocFilter);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Cyber Threat Intelligence &amp; MITRE ATT&amp;CK
          </h2>
          <p className="text-muted-foreground text-xs">
            Server-side VirusTotal, AbuseIPDB, NVD CVE v2.0 enrichment with 15-minute
            caching, rate-limit protection, and ATT&amp;CK technique mapping.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO INTELLIGENCE
            </Badge>
          )}
          <Button size="xs" variant="outline" onClick={() => void loadAll()}>
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      {/* IOC Lookup + CVE Explorer */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Search className="size-4 text-[#00D9FF]" />
              IOC Reputation Lookup (VirusTotal / AbuseIPDB / NVD)
            </CardTitle>
            <CardDescription className="text-xs">
              Validates indicator syntax strictly before contacting approved provider
              APIs. Never uploads local evidence files automatically.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <select
                aria-label="Indicator type"
                value={indicatorType}
                onChange={(e) => setIndicatorType(e.target.value as CtiIndicatorType)}
                className="bg-background rounded-md border border-white/10 px-2.5 py-1.5 font-mono text-xs"
              >
                <option value="ipv4">IPv4</option>
                <option value="ipv6">IPv6</option>
                <option value="domain">Domain</option>
                <option value="sha256">SHA-256</option>
                <option value="cve">CVE ID</option>
              </select>
              <Input
                value={indicatorVal}
                onChange={(e) => setIndicatorVal(e.target.value)}
                placeholder="198.51.100.44 or domain or SHA-256..."
                className="min-w-[200px] flex-1 font-mono text-xs"
              />
              <select
                aria-label="IOC category"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="bg-background rounded-md border border-white/10 px-2 py-1.5 font-mono text-xs"
              >
                <option value="scanner_ip">Scanner IP</option>
                <option value="c2_server">C2 Server</option>
                <option value="malware_hash">Malware Hash</option>
                <option value="phishing_domain">Phishing Domain</option>
                <option value="brute_force">Brute Force</option>
              </select>
            </div>
            {canWrite && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={saveAsIoc}
                    onChange={(e) => setSaveAsIoc(e.target.checked)}
                    className="size-3.5 rounded"
                  />
                  Store result in IOC table
                </label>
                <div className="flex gap-2">
                  <Button
                    size="xs"
                    variant="outline"
                    disabled={busy === "lookup"}
                    onClick={() => void handleLookup(true)}
                  >
                    Force Refresh
                  </Button>
                  <Button
                    size="xs"
                    disabled={busy === "lookup"}
                    onClick={() => void handleLookup(false)}
                  >
                    <Search className="size-3" />
                    {busy === "lookup" ? "Querying..." : "Run Lookup"}
                  </Button>
                </div>
              </div>
            )}

            {lookupResults.length > 0 && (
              <div className="space-y-2 border-t border-white/10 pt-3">
                {lookupResults.map((res, idx) => (
                  <div
                    key={`${res.provider}-${idx}`}
                    className="rounded-lg border border-white/10 p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-bold text-[#00D9FF] uppercase">
                        {res.source_attribution}
                      </span>
                      <div className="flex items-center gap-1.5">
                        {res.from_cache && (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            CACHED
                          </Badge>
                        )}
                        <Badge
                          variant={
                            res.status === "hit"
                              ? "destructive"
                              : res.status === "clean"
                                ? "success"
                                : "warning"
                          }
                          className="font-mono text-[10px] uppercase"
                        >
                          {res.status}
                        </Badge>
                        {res.risk_score != null && (
                          <Badge variant="secondary" className="font-mono text-[10px]">
                            Risk {res.risk_score}
                          </Badge>
                        )}
                      </div>
                    </div>
                    <p className="text-muted-foreground mt-1.5">{res.summary}</p>
                    <p className="text-muted-foreground mt-1 font-mono text-[10px]">
                      Updated: {new Date(res.last_updated_at).toLocaleString()}
                      {res.mitre_technique
                        ? ` · ATT&CK: ${res.mitre_tactic} (${res.mitre_technique})`
                        : ""}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Database className="size-4 text-[#00D9FF]" />
              NVD CVE Explorer
            </CardTitle>
            <CardDescription className="text-xs">
              Query NIST NVD v2.0 by CVE ID or software keyword with CVSS severity.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex gap-2">
              <Input
                value={cveQuery}
                onChange={(e) => setCveQuery(e.target.value)}
                placeholder="CVE-2024-6387 or openssh"
                className="font-mono text-xs"
              />
              <Button
                size="sm"
                disabled={busy === "cve"}
                onClick={() => void handleSearchCve()}
              >
                Search
              </Button>
            </div>
            <div className="max-h-56 space-y-2 overflow-y-auto">
              {cveResults.length === 0 ? (
                <p className="text-muted-foreground py-6 text-center text-xs">
                  Enter a CVE identifier or package keyword to query NVD v2.0.
                </p>
              ) : (
                cveResults.map((c) => (
                  <div
                    key={c.cve_id}
                    className="rounded-lg border border-white/10 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-[#00D9FF]">
                        {c.cve_id}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          CVSS {c.cvss_score != null ? c.cvss_score.toFixed(1) : "N/A"}
                        </Badge>
                        <SeverityBadge
                          severity={
                            (c.cvss_severity as
                              "info" | "low" | "medium" | "high" | "critical") ?? "medium"
                          }
                        />
                      </div>
                    </div>
                    <p className="text-muted-foreground mt-1 line-clamp-3">
                      {c.description}
                    </p>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* IOC Management Table */}
      <Card className="glass-panel">
        <CardHeader className="flex flex-wrap items-center justify-between gap-3 sm:flex-row">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Globe className="size-4 text-[#00D9FF]" />
              Threat Indicators (IOCs)
            </CardTitle>
            <CardDescription className="text-xs">
              Categorized IPs, domains, hashes, and MITRE mappings scoped by organization.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter IOC category"
              value={iocFilter}
              onChange={(e) => setIocFilter(e.target.value)}
              className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-xs"
            >
              <option value="all">All Categories</option>
              <option value="scanner_ip">Scanner IP</option>
              <option value="c2_server">C2 Server</option>
              <option value="malware_hash">Malware Hash</option>
              <option value="phishing_domain">Phishing Domain</option>
              <option value="malicious_host">Malicious Host</option>
            </select>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {canWrite && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-white/10 p-2.5">
              <select
                aria-label="New IOC type"
                value={newIocType}
                onChange={(e) =>
                  setNewIocType(e.target.value as "ipv4" | "domain" | "sha256")
                }
                className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-xs"
              >
                <option value="ipv4">IPv4</option>
                <option value="domain">Domain</option>
                <option value="sha256">SHA-256</option>
              </select>
              <Input
                value={newIocVal}
                onChange={(e) => setNewIocVal(e.target.value)}
                placeholder="Add curated IOC (e.g., 203.0.113.55)"
                className="h-8 min-w-[200px] flex-1 font-mono text-xs"
              />
              <select
                aria-label="New IOC category"
                value={newIocCat}
                onChange={(e) => setNewIocCat(e.target.value)}
                className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-xs"
              >
                <option value="malicious_host">Malicious Host</option>
                <option value="c2_server">C2 Server</option>
                <option value="scanner_ip">Scanner IP</option>
                <option value="phishing_domain">Phishing Domain</option>
                <option value="malware_hash">Malware Hash</option>
              </select>
              <Button
                size="xs"
                disabled={busy === "add-ioc"}
                onClick={() => void handleCreateIoc()}
              >
                <Plus className="size-3" />
                Add IOC
              </Button>
            </div>
          )}

          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Indicator</TableHead>
                  <TableHead>Type / Category</TableHead>
                  <TableHead>ATT&amp;CK</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredIocs.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={6}
                      className="text-muted-foreground py-5 text-center text-xs"
                    >
                      No IOCs recorded for this filter.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredIocs.map((ioc) => (
                    <TableRow key={ioc.id}>
                      <TableCell className="text-primary max-w-[200px] truncate font-mono text-xs">
                        {ioc.indicator_value}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        <Badge variant="outline" className="mr-1.5 text-[10px]">
                          {ioc.indicator_type}
                        </Badge>
                        {ioc.category}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {ioc.mitre_technique
                          ? `${ioc.mitre_technique} (${ioc.mitre_tactic ?? ""})`
                          : "—"}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {ioc.confidence}%
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">
                        {ioc.source}
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          disabled={!canWrite}
                          onClick={() => void handleToggleIocActive(ioc)}
                        >
                          <Badge variant={ioc.is_active ? "success" : "outline"}>
                            {ioc.is_active ? "ACTIVE" : "INACTIVE"}
                          </Badge>
                        </button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Lookup History + MITRE ATT&CK Coverage Matrix */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <History className="size-4 text-[#00D9FF]" />
              Threat Intelligence History
            </CardTitle>
          </CardHeader>
          <CardContent className="max-h-80 space-y-2 overflow-y-auto text-xs">
            {history.length === 0 ? (
              <p className="text-muted-foreground py-6 text-center">
                No lookups recorded yet.
              </p>
            ) : (
              history.map((h, i) => (
                <div
                  key={h.id ?? i}
                  className="rounded border border-white/10 p-2.5 font-mono text-[11px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-semibold text-[#00D9FF]">
                      {h.indicator_value}
                    </span>
                    <Badge variant="outline" className="text-[10px] uppercase">
                      {h.provider} · {h.status}
                    </Badge>
                  </div>
                  <p className="text-muted-foreground mt-1 font-sans text-xs">
                    {h.summary}
                  </p>
                  <p className="text-muted-foreground mt-1 text-[10px]">
                    {new Date(h.last_updated_at).toLocaleString()}
                  </p>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Shield className="size-4 text-[#00D9FF]" />
              MITRE ATT&amp;CK Coverage Matrix
            </CardTitle>
            <CardDescription className="text-xs">
              Correlated counts across ingested SIEM detections and categorized IOCs.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            {mitreMatrix.map((t) => (
              <div
                key={t.technique_id}
                className="border-border bg-background/70 rounded-lg border p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-primary font-mono text-xs font-bold">
                    {t.technique_id}
                  </span>
                  <SeverityBadge severity={t.severity} />
                </div>
                <p className="mt-1.5 text-sm font-medium">{t.name}</p>
                <p className="text-muted-foreground text-xs">Tactic: {t.tactic}</p>
                <div className="text-muted-foreground mt-2 flex gap-3 font-mono text-[10px]">
                  <span>Events: {t.observed_events_count}</span>
                  <span>IOCs: {t.linked_iocs_count}</span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

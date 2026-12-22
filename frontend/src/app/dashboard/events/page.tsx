"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FlaskConical,
  Search,
  Sparkles,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { SeverityBadge } from "@/components/dashboard/severity-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { SeverityLevel } from "@/data/demo-soc-data";
import { SYNTHETIC_DEMO_EVENTS } from "@/data/synthetic-demo-dataset";
import {
  exportEventsCsvApi,
  fetchEventDetailApi,
  fetchEventsApi,
  importEventsFileApi,
  ingestRawEventsApi,
  seedSyntheticEventsApi,
  type DatasetMode,
  type LogFormatType,
  type NormalizedSecurityEvent,
  type SecurityEventDetail,
} from "@/lib/api";

const SAMPLE_LOG_SNIPPETS: Record<LogFormatType, string> = {
  wazuh: JSON.stringify(
    {
      id: "wazuh-sample-1",
      timestamp: "2026-12-11T12:00:00Z",
      rule: {
        id: "5712",
        level: 12,
        description: "SSHD brute force trying to get access to the system",
        groups: ["authentication_failed"],
        mitre: { id: ["T1110.001"], tactic: ["Credential Access"] },
      },
      agent: { name: "prod-auth-01", ip: "192.0.2.15" },
      data: { srcip: "198.51.100.44", protocol: "SSH" },
    },
    null,
    2
  ),
  snort:
    "12/11-12:05:00.123456 [**] [1:2019401:5] ET EXPLOIT SQL Injection Attempt [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 203.0.113.71:51244 -> 192.0.2.15:443",
  windows_event: `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime="2026-12-11T12:10:00Z"/>
    <EventRecordID>9001</EventRecordID>
    <Channel>Security</Channel>
    <Computer>fin-ws-019</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">Administrator</Data>
    <Data Name="IpAddress">198.51.100.88</Data>
  </EventData>
</Event>`,
  linux_auth:
    "2026-12-11T12:12:00Z prod-auth-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.19 port 22441 ssh2",
  json: JSON.stringify(
    [
      {
        timestamp: "2026-12-11T12:15:00Z",
        source: "json_import",
        hostname: "edge-fw-02",
        source_ip: "192.0.2.99",
        destination_ip: "198.51.100.10",
        protocol: "TCP",
        event_category: "firewall_drop",
        severity: "high",
        rule_id: "FW-BLOCK-443",
        description: "Blocked suspicious outbound TLS connection",
      },
    ],
    null,
    2
  ),
  csv: "timestamp,source,hostname,source_ip,destination_ip,protocol,event_category,severity,rule_id,description\n2026-12-11T12:20:00Z,csv_import,db-replica-03,203.0.113.55,198.51.100.28,TCP,db_audit,medium,DB-104,Unexpected schema query burst",
};

function toSeverityLevel(sev: string): SeverityLevel {
  const lower = sev.toLowerCase();
  if (
    lower === "critical" ||
    lower === "high" ||
    lower === "medium" ||
    lower === "low" ||
    lower === "info"
  ) {
    return lower;
  }
  return "info";
}

export default function EventsPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [datasetMode, setDatasetMode] = useState<DatasetMode>("live");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const [apiEvents, setApiEvents] = useState<NormalizedSecurityEvent[] | null>(null);
  const [apiTotal, setApiTotal] = useState(0);
  const [apiTotalPages, setApiTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);

  const [selectedDetail, setSelectedDetail] = useState<SecurityEventDetail | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importFormat, setImportFormat] = useState<LogFormatType>("wazuh");
  const [rawLogText, setRawLogText] = useState(SAMPLE_LOG_SNIPPETS.wazuh);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [ingesting, setIngesting] = useState(false);

  const canWrite =
    !isDemoMode &&
    Boolean(accessToken) &&
    (activeRole === "administrator" || activeRole === "soc_analyst");

  const loadEvents = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setApiEvents(null);
      return;
    }

    setLoading(true);
    const res = await fetchEventsApi(
      accessToken,
      {
        page,
        page_size: pageSize,
        q: query.trim() || undefined,
        severity: severityFilter,
        source: sourceFilter,
        start_date: startDate ? `${startDate}T00:00:00Z` : undefined,
        end_date: endDate ? `${endDate}T23:59:59Z` : undefined,
        dataset_mode: datasetMode,
      },
      activeOrgId
    );
    setLoading(false);

    if (res.ok && res.data) {
      setApiEvents(res.data.items);
      setApiTotal(res.data.total);
      setApiTotalPages(res.data.total_pages);
    } else {
      setApiEvents(null);
    }
  }, [
    accessToken,
    activeOrgId,
    datasetMode,
    endDate,
    isDemoMode,
    page,
    query,
    severityFilter,
    sourceFilter,
    startDate,
  ]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadEvents();
    });
    return () => cancelAnimationFrame(id);
  }, [loadEvents]);

  // Offline / Demo fallback filtering over the 220-event RFC 5737 synthetic dataset
  const demoFiltered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return SYNTHETIC_DEMO_EVENTS.filter((evt) => {
      if (sourceFilter !== "all" && evt.source !== sourceFilter) return false;
      if (severityFilter !== "all" && evt.severity !== severityFilter) return false;
      if (startDate && evt.timestamp < `${startDate}T00:00:00Z`) return false;
      if (endDate && evt.timestamp > `${endDate}T23:59:59Z`) return false;
      if (q) {
        const hay = [
          evt.hostname ?? "",
          evt.source_ip ?? "",
          evt.destination_ip ?? "",
          evt.rule_id ?? "",
          evt.description,
          evt.event_category,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [endDate, query, severityFilter, sourceFilter, startDate]);

  const isUsingApi = apiEvents !== null;
  const displayRows: NormalizedSecurityEvent[] = isUsingApi
    ? apiEvents
    : demoFiltered.slice((page - 1) * pageSize, page * pageSize);
  const totalCount = isUsingApi ? apiTotal : demoFiltered.length;
  const totalPages = isUsingApi
    ? apiTotalPages
    : Math.max(1, Math.ceil(demoFiltered.length / pageSize));

  const handleInspect = async (evt: NormalizedSecurityEvent) => {
    if (isUsingApi && accessToken && activeOrgId) {
      const res = await fetchEventDetailApi(accessToken, evt.id, activeOrgId);
      if (res.ok && res.data) {
        setSelectedDetail(res.data);
        return;
      }
    }
    const localMatch = SYNTHETIC_DEMO_EVENTS.find((d) => d.id === evt.id);
    setSelectedDetail(
      localMatch ?? {
        ...evt,
        mitre_tactic: null,
        mitre_technique: null,
        dedup_hash: null,
        ingested_at: evt.timestamp,
        raw_payload: evt as unknown as Record<string, unknown>,
      }
    );
  };

  const handleExportCsv = async () => {
    let csvText = "";
    if (isUsingApi && accessToken && activeOrgId) {
      const res = await exportEventsCsvApi(
        accessToken,
        {
          q: query.trim() || undefined,
          severity: severityFilter,
          source: sourceFilter,
          start_date: startDate ? `${startDate}T00:00:00Z` : undefined,
          end_date: endDate ? `${endDate}T23:59:59Z` : undefined,
          dataset_mode: datasetMode,
        },
        activeOrgId
      );
      if (!res.ok || !res.csvText) {
        toast.error("CSV export failed", { description: res.error });
        return;
      }
      csvText = res.csvText;
    } else {
      const header =
        "event_id,timestamp_utc,organization_id,ingest_source_type,is_synthetic,source,hostname,source_ip,destination_ip,protocol,event_category,severity,rule_id,description,raw_event_ref";
      const lines = demoFiltered.map((r) =>
        [
          r.id,
          r.timestamp,
          r.organization_id,
          r.ingest_source_type,
          r.is_synthetic,
          r.source,
          r.hostname ?? "",
          r.source_ip ?? "",
          r.destination_ip ?? "",
          r.protocol ?? "",
          r.event_category,
          r.severity,
          r.rule_id ?? "",
          `"${r.description.replace(/"/g, '""')}"`,
          r.raw_event_ref ?? "",
        ].join(",")
      );
      csvText = [header, ...lines].join("\n");
    }

    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cybersentinel-events-${isUsingApi ? datasetMode : "synthetic-demo"}.csv`;
    link.click();
    URL.revokeObjectURL(url);
    toast.success("CSV exported");
  };

  const handleIngestSubmit = async () => {
    if (!canWrite || !accessToken || !activeOrgId) {
      toast.info(
        "Log import requires authenticated Administrator or SOC Analyst session"
      );
      return;
    }

    setIngesting(true);
    const res = uploadFile
      ? await importEventsFileApi(accessToken, uploadFile, importFormat, activeOrgId)
      : await ingestRawEventsApi(
          accessToken,
          {
            format: importFormat,
            content: rawLogText,
            ingest_source_type: "imported",
          },
          activeOrgId
        );
    setIngesting(false);

    if (!res.ok || !res.data) {
      toast.error("Log ingestion failed", { description: res.error });
      return;
    }

    toast.success(
      `Imported ${res.data.inserted_count} event(s) (${res.data.duplicate_count} deduplicated)`
    );
    setImportOpen(false);
    setUploadFile(null);
    setDatasetMode("imported");
    setPage(1);
    void loadEvents();
  };

  const handleSeedSynthetic = async () => {
    if (!canWrite || !accessToken || !activeOrgId) {
      toast.info("Already viewing 220 isolated RFC 5737 synthetic events in Demo Mode");
      return;
    }
    const res = await seedSyntheticEventsApi(accessToken, 220, activeOrgId);
    if (!res.ok || !res.data) {
      toast.error("Synthetic dataset seeding failed", { description: res.error });
      return;
    }
    toast.success(
      `Seeded ${res.data.inserted_count} synthetic events (${res.data.duplicate_count} already present)`
    );
    setDatasetMode("synthetic");
    setPage(1);
    void loadEvents();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            Centralized SIEM Security Events
          </h2>
          <p className="text-muted-foreground text-xs">
            Normalized multi-format ingestion, deduplication, search, filtering &amp; CSV
            export ({totalCount.toLocaleString()} events).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isDemoMode && accessToken && (
            <Tabs
              value={datasetMode}
              onValueChange={(v) => {
                setDatasetMode(v as DatasetMode);
                setPage(1);
              }}
            >
              <TabsList>
                <TabsTrigger value="live">Live</TabsTrigger>
                <TabsTrigger value="imported">Imported</TabsTrigger>
                <TabsTrigger value="synthetic">Synthetic</TabsTrigger>
              </TabsList>
            </Tabs>
          )}

          <Button variant="outline" size="sm" onClick={() => setImportOpen(true)}>
            <Upload className="size-4" />
            Import Logs
          </Button>
          <Button variant="outline" size="sm" onClick={() => void handleSeedSynthetic()}>
            <Sparkles className="size-4 text-[#00D9FF]" />
            Seed 220 Synthetic
          </Button>
          <Button variant="outline" size="sm" onClick={() => void handleExportCsv()}>
            <Download className="size-4" />
            Export CSV
          </Button>
        </div>
      </div>

      {/* Dataset Honesty Notice */}
      <div className="border-border bg-card/70 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <FlaskConical className="size-4 text-[#00D9FF]" />
          <span>
            {isUsingApi
              ? datasetMode === "live"
                ? "Showing isolated live monitoring records (`is_synthetic = false`)."
                : `Showing isolated ${datasetMode} records — historical/demo dataset (not real-time monitoring).`
              : "Offline Demo Mode: displaying 220 isolated synthetic events using RFC 5737 documentation IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."}
          </span>
        </div>
        <Badge variant="outline" className="font-mono text-[10px] uppercase">
          {isUsingApi ? datasetMode : "synthetic fallback"}
        </Badge>
      </div>

      {/* Filters */}
      <Card className="glass-panel">
        <CardHeader className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-12">
            <div className="relative sm:col-span-2 lg:col-span-4">
              <Search className="text-muted-foreground absolute top-2.5 left-2.5 size-4" />
              <Input
                className="pl-8"
                placeholder="Search host, IP, rule ID, description..."
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(1);
                }}
              />
            </div>

            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="border-input bg-background h-9 w-full rounded-md border px-3 text-xs leading-normal lg:col-span-2"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>

            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => {
                setSourceFilter(e.target.value);
                setPage(1);
              }}
              className="border-input bg-background h-9 w-full rounded-md border px-3 text-xs leading-normal lg:col-span-2"
            >
              <option value="all">All Sources</option>
              <option value="wazuh">Wazuh</option>
              <option value="snort">Snort</option>
              <option value="windows_event">Windows Event</option>
              <option value="linux_auth">Linux Auth</option>
              <option value="ml_engine">ML Engine</option>
              <option value="nmap">Nmap</option>
              <option value="owasp_zap">OWASP ZAP</option>
              <option value="json_import">JSON Import</option>
              <option value="csv_import">CSV Import</option>
            </select>

            <Input
              type="date"
              aria-label="Start date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(1);
              }}
              className="text-xs lg:col-span-2"
            />
            <Input
              type="date"
              aria-label="End date"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(1);
              }}
              className="text-xs lg:col-span-2"
            />
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Timestamp (UTC)</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Hostname</TableHead>
                  <TableHead>Source -&gt; Dest IP</TableHead>
                  <TableHead>Proto</TableHead>
                  <TableHead>Rule</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead className="text-right">Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading ? (
                  <TableRow>
                    <TableCell colSpan={9} className="py-8 text-center text-xs">
                      Loading security events...
                    </TableCell>
                  </TableRow>
                ) : displayRows.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={9}
                      className="text-muted-foreground py-8 text-center text-xs"
                    >
                      No security events match your active filters.
                    </TableCell>
                  </TableRow>
                ) : (
                  displayRows.map((evt) => (
                    <TableRow key={evt.id}>
                      <TableCell className="text-muted-foreground font-mono text-xs">
                        {evt.timestamp.slice(0, 19).replace("T", " ")}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-[11px]">
                          {evt.source}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {evt.hostname ?? "—"}
                      </TableCell>
                      <TableCell className="text-muted-foreground font-mono text-xs">
                        {evt.source_ip ?? "—"} -&gt; {evt.destination_ip ?? "—"}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {evt.protocol ?? "—"}
                      </TableCell>
                      <TableCell className="text-primary font-mono text-xs">
                        {evt.rule_id ?? "—"}
                      </TableCell>
                      <TableCell className="max-w-xs truncate text-xs">
                        {evt.description}
                      </TableCell>
                      <TableCell>
                        <SeverityBadge severity={toSeverityLevel(evt.severity)} />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="xs"
                          variant="ghost"
                          onClick={() => void handleInspect(evt)}
                        >
                          <Eye className="size-3.5" />
                          Inspect
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>

          {/* Pagination */}
          <div className="border-border text-muted-foreground flex items-center justify-between border-t pt-3 text-xs">
            <span>
              Page {page} of {totalPages} ({totalCount.toLocaleString()} events)
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="xs"
                variant="outline"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                <ChevronLeft className="size-3.5" />
                Prev
              </Button>
              <Button
                size="xs"
                variant="outline"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              >
                Next
                <ChevronRight className="size-3.5" />
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Event Details Modal */}
      <Dialog
        open={Boolean(selectedDetail)}
        onOpenChange={(open) => {
          if (!open) setSelectedDetail(null);
        }}
      >
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="text-primary font-mono text-sm">
              Event {selectedDetail?.id}
            </DialogTitle>
            <DialogDescription>
              Org: {selectedDetail?.organization_id} · Category:{" "}
              {selectedDetail?.event_category} · Ref:{" "}
              {selectedDetail?.raw_event_ref ?? "—"}
            </DialogDescription>
          </DialogHeader>
          {selectedDetail && (
            <div className="space-y-3">
              <div className="border-border bg-background/60 grid grid-cols-2 gap-2 rounded-lg border p-3 font-mono text-xs sm:grid-cols-3">
                <div>
                  <span className="text-muted-foreground">Source:</span>{" "}
                  {selectedDetail.source}
                </div>
                <div>
                  <span className="text-muted-foreground">Host:</span>{" "}
                  {selectedDetail.hostname ?? "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Protocol:</span>{" "}
                  {selectedDetail.protocol ?? "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Src IP:</span>{" "}
                  {selectedDetail.source_ip ?? "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Dst IP:</span>{" "}
                  {selectedDetail.destination_ip ?? "—"}
                </div>
                <div>
                  <span className="text-muted-foreground">Rule ID:</span>{" "}
                  {selectedDetail.rule_id ?? "—"}
                </div>
              </div>
              <pre className="border-border bg-background text-primary max-h-60 overflow-auto rounded-lg border p-3 font-mono text-xs">
                {JSON.stringify(selectedDetail.raw_payload, null, 2)}
              </pre>
            </div>
          )}
        </DialogContent>
      </Dialog>

      {/* Import / Ingest Modal */}
      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>Import &amp; Normalize Security Logs</DialogTitle>
            <DialogDescription>
              Supports JSON, CSV, Wazuh JSON, Snort alerts, Windows XML/JSON, and Linux
              auth logs. Duplicate events are automatically filtered by SHA-256 hash.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="log-format" className="text-xs font-medium">
                Log Adapter:
              </label>
              <select
                id="log-format"
                value={importFormat}
                onChange={(e) => {
                  const fmt = e.target.value as LogFormatType;
                  setImportFormat(fmt);
                  setRawLogText(SAMPLE_LOG_SNIPPETS[fmt]);
                }}
                className="border-input bg-background h-9 rounded-md border px-3 text-xs"
              >
                <option value="wazuh">Wazuh JSON</option>
                <option value="snort">Snort Alert</option>
                <option value="windows_event">Windows Event (XML/JSON)</option>
                <option value="linux_auth">Linux auth.log</option>
                <option value="json">Generic JSON / NDJSON</option>
                <option value="csv">CSV Export</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="log-file-upload" className="text-xs font-medium">
                Upload File (.json, .csv, .log, .txt, .xml) — optional
              </label>
              <Input
                id="log-file-upload"
                type="file"
                accept=".json,.ndjson,.csv,.log,.txt,.xml"
                onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
              />
            </div>

            {!uploadFile && (
              <div className="space-y-1.5">
                <label htmlFor="raw-log-text" className="text-xs font-medium">
                  Or Paste Raw Log Payload
                </label>
                <textarea
                  id="raw-log-text"
                  rows={7}
                  value={rawLogText}
                  onChange={(e) => setRawLogText(e.target.value)}
                  className="border-input bg-background focus-visible:border-ring w-full rounded-md border p-3 font-mono text-xs outline-none"
                />
              </div>
            )}

            <div className="flex justify-end gap-2">
              <Button variant="outline" size="sm" onClick={() => setImportOpen(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={ingesting}
                onClick={() => void handleIngestSubmit()}
              >
                <Upload className="size-4" />
                {ingesting ? "Ingesting..." : "Normalize & Store"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

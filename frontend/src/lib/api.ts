export interface HealthChecks {
  api: "ok";
  database: string;
}

export interface BackendHealthPayload {
  status: "healthy" | "degraded";
  service: string;
  version: string;
  phase: string;
  environment: string;
  timestamp: string;
  uptime_seconds: number;
  python_version: string;
  checks: HealthChecks;
  planned_modules: Record<string, string>;
}

export interface HealthProbeResult {
  ok: boolean;
  latencyMs: number;
  endpointUrl: string;
  checkedAt: string;
  data?: BackendHealthPayload;
  error?: string;
}

export type RoleType = "administrator" | "soc_analyst" | "viewer";
export type DatasetMode = "live" | "imported" | "synthetic";
export type LogFormatType =
  "json" | "csv" | "windows_event" | "linux_auth" | "wazuh" | "snort";

export interface OrganizationMembership {
  organization_id: string;
  organization_name: string;
  organization_slug: string;
  role: RoleType;
}

export interface BackendCurrentUser {
  user_id: string;
  email: string;
  full_name: string | null;
  default_organization_id: string | null;
  active_organization_id: string | null;
  active_role: RoleType | null;
  memberships: OrganizationMembership[];
}

export interface OrganizationMemberRecord {
  membership_id: string;
  user_id: string;
  email: string;
  full_name: string | null;
  role: RoleType;
  joined_at: string;
}

export interface SignedUrlPayload {
  bucket: "evidence" | "reports";
  organization_id: string;
  scoped_path: string;
  action: "download" | "upload";
  expires_in_seconds: number;
  signed_url: string;
}

export interface NormalizedSecurityEvent {
  id: string;
  timestamp: string;
  organization_id: string;
  source: string;
  hostname: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  protocol: string | null;
  event_category: string;
  severity: string;
  rule_id: string | null;
  description: string;
  raw_event_ref: string | null;
  ingest_source_type: DatasetMode;
  is_synthetic: boolean;
}

export interface SecurityEventDetail extends NormalizedSecurityEvent {
  mitre_tactic: string | null;
  mitre_technique: string | null;
  dedup_hash: string | null;
  ingested_at: string;
  raw_payload: Record<string, unknown>;
}

export interface PaginatedEventsPayload {
  items: NormalizedSecurityEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  dataset_mode: DatasetMode;
  is_realtime_monitoring: boolean;
  notice: string;
}

export interface EventIngestResult {
  format: string;
  ingest_source_type: DatasetMode;
  received_count: number;
  inserted_count: number;
  duplicate_count: number;
  event_ids: string[];
}

export interface SyntheticSeedResult {
  generated_count: number;
  inserted_count: number;
  duplicate_count: number;
  dataset_mode: "synthetic";
  is_realtime_monitoring: boolean;
  reserved_ip_ranges: string[];
}

export interface DashboardMetricsPayload {
  organization_id: string;
  dataset_mode: DatasetMode;
  is_realtime_monitoring: boolean;
  monitoring_notice: string;
  total_events: number;
  critical_alerts: number;
  active_incidents: number;
  resolved_incidents: number;
  monitored_endpoints: number;
  security_posture_score: number;
  severity_distribution: Array<{ name: string; value: number }>;
  source_distribution: Record<string, number>;
  event_trends: Array<{ bucket: string; total: number; critical_or_high: number }>;
  active_endpoints: Array<{
    id: string;
    hostname: string;
    ip_address: string;
    os_family: string | null;
    asset_type: string;
    criticality: string;
    status: string;
  }>;
  recent_security_activity: NormalizedSecurityEvent[];
}

export interface AssetRecord {
  id: string;
  organization_id: string;
  hostname: string;
  ip_address: string;
  os_family: string | null;
  asset_type: string;
  criticality: string;
  status: string;
  created_at: string;
}

export interface AgentRecord {
  id: string;
  organization_id: string;
  asset_id: string | null;
  agent_name: string;
  agent_type: string;
  external_agent_id: string;
  version: string | null;
  status: string;
  last_heartbeat_at: string | null;
  created_at: string;
}

export interface NotificationRecord {
  id: string;
  organization_id: string;
  recipient_id: string | null;
  title: string;
  message: string;
  severity: string;
  link_path: string | null;
  is_read: boolean;
  read_at: string | null;
  created_at: string;
}

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured && configured.length > 0) {
    return configured.replace(/\/+$/, "").replace(/\/api\/v1$/, "");
  }
  return "http://localhost:8000";
}

export function getApiV1Url(): string {
  return `${getApiBaseUrl()}/api/v1`;
}

export async function probeBackendHealth(): Promise<HealthProbeResult> {
  const endpointUrl = `${getApiV1Url()}/health`;
  const startedAt = performance.now();
  const checkedAt = new Date().toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });

  try {
    const response = await fetch(endpointUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });

    const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));

    if (!response.ok) {
      return {
        ok: false,
        latencyMs,
        endpointUrl,
        checkedAt,
        error: `HTTP ${response.status} ${response.statusText}`,
      };
    }

    const data = (await response.json()) as BackendHealthPayload;
    return { ok: true, latencyMs, endpointUrl, checkedAt, data };
  } catch (err) {
    const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));
    const message =
      err instanceof Error ? err.message : "Unable to reach FastAPI backend";
    return { ok: false, latencyMs, endpointUrl, checkedAt, error: message };
  }
}

function buildAuthHeaders(
  accessToken: string,
  organizationId?: string | null,
  jsonBody = true
): HeadersInit {
  const headers: Record<string, string> = {
    Accept: "application/json",
    Authorization: `Bearer ${accessToken}`,
  };
  if (jsonBody) {
    headers["Content-Type"] = "application/json";
  }
  if (organizationId) {
    headers["X-Organization-Id"] = organizationId;
  }
  return headers;
}

async function parseErrorDetail(res: Response): Promise<string> {
  const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
  return errBody.detail ?? `HTTP ${res.status}`;
}

export async function fetchBackendCurrentUser(
  accessToken: string,
  organizationId?: string | null
): Promise<BackendCurrentUser | null> {
  try {
    const res = await fetch(`${getApiV1Url()}/auth/me`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return null;
    return (await res.json()) as BackendCurrentUser;
  } catch {
    return null;
  }
}

export async function updateBackendProfile(
  accessToken: string,
  payload: { full_name?: string; default_organization_id?: string | null }
): Promise<{ ok: boolean; data?: BackendCurrentUser; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/auth/profile`, {
      method: "PATCH",
      headers: buildAuthHeaders(accessToken),
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as BackendCurrentUser };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchOrganizationMembers(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: OrganizationMemberRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations/members`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationMemberRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function updateOrganizationMemberRole(
  accessToken: string,
  membershipId: string,
  role: RoleType,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: OrganizationMemberRecord; error?: string }> {
  try {
    const res = await fetch(
      `${getApiV1Url()}/organizations/members/${membershipId}/role`,
      {
        method: "PATCH",
        headers: buildAuthHeaders(accessToken, organizationId),
        body: JSON.stringify({ role }),
      }
    );
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationMemberRecord };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function requestStorageSignedUrl(
  accessToken: string,
  payload: {
    bucket: "evidence" | "reports";
    object_path: string;
    action: "download" | "upload";
  },
  organizationId?: string | null
): Promise<{ ok: boolean; data?: SignedUrlPayload; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/storage/signed-url`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as SignedUrlPayload };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchDashboardMetricsApi(
  accessToken: string,
  datasetMode: DatasetMode,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: DashboardMetricsPayload; error?: string }> {
  try {
    const res = await fetch(
      `${getApiV1Url()}/dashboard?dataset_mode=${encodeURIComponent(datasetMode)}`,
      {
        method: "GET",
        headers: buildAuthHeaders(accessToken, organizationId),
        cache: "no-store",
      }
    );
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as DashboardMetricsPayload };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export interface EventQueryParams {
  page?: number;
  page_size?: number;
  q?: string;
  severity?: string;
  source?: string;
  start_date?: string;
  end_date?: string;
  dataset_mode?: DatasetMode;
}

function buildEventQueryString(params: EventQueryParams): string {
  const qs = new URLSearchParams();
  if (params.page) qs.set("page", String(params.page));
  if (params.page_size) qs.set("page_size", String(params.page_size));
  if (params.q) qs.set("q", params.q);
  if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
  if (params.source && params.source !== "all") qs.set("source", params.source);
  if (params.start_date) qs.set("start_date", params.start_date);
  if (params.end_date) qs.set("end_date", params.end_date);
  if (params.dataset_mode) qs.set("dataset_mode", params.dataset_mode);
  return qs.toString();
}

export async function fetchEventsApi(
  accessToken: string,
  params: EventQueryParams,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: PaginatedEventsPayload; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/events?${buildEventQueryString(params)}`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as PaginatedEventsPayload };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchEventDetailApi(
  accessToken: string,
  eventId: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: SecurityEventDetail; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/events/${eventId}`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as SecurityEventDetail };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function ingestRawEventsApi(
  accessToken: string,
  payload: {
    format: LogFormatType;
    content: string;
    ingest_source_type?: "live" | "imported";
  },
  organizationId?: string | null
): Promise<{ ok: boolean; data?: EventIngestResult; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/events/ingest`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
      body: JSON.stringify({
        format: payload.format,
        content: payload.content,
        ingest_source_type: payload.ingest_source_type ?? "imported",
      }),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as EventIngestResult };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function importEventsFileApi(
  accessToken: string,
  file: File,
  format?: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: EventIngestResult; error?: string }> {
  try {
    const formData = new FormData();
    formData.append("file", file);
    if (format && format !== "auto") {
      formData.append("format", format);
    }
    const res = await fetch(`${getApiV1Url()}/events/import`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId, false),
      body: formData,
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as EventIngestResult };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function seedSyntheticEventsApi(
  accessToken: string,
  count = 220,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: SyntheticSeedResult; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/events/synthetic-seed`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
      body: JSON.stringify({ count }),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as SyntheticSeedResult };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function exportEventsCsvApi(
  accessToken: string,
  params: EventQueryParams,
  organizationId?: string | null
): Promise<{ ok: boolean; csvText?: string; error?: string }> {
  try {
    const res = await fetch(
      `${getApiV1Url()}/events/export?${buildEventQueryString(params)}`,
      {
        method: "GET",
        headers: buildAuthHeaders(accessToken, organizationId, false),
      }
    );
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, csvText: await res.text() };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchAssetsApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: AssetRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/assets`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as AssetRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchAgentsApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: AgentRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/agents`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as AgentRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchNotificationsApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: NotificationRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/notifications`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as NotificationRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function markNotificationReadApi(
  accessToken: string,
  notificationId: string,
  organizationId?: string | null
): Promise<boolean> {
  try {
    const res = await fetch(`${getApiV1Url()}/notifications/${notificationId}/read`, {
      method: "PATCH",
      headers: buildAuthHeaders(accessToken, organizationId),
    });
    return res.ok;
  } catch {
    return false;
  }
}

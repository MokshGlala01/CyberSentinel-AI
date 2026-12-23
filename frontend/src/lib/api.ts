export interface HealthChecks {
  api: "ok";
  database: string;
  database_detail?: string;
  schema_status?: string;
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
  ownership_confirmed?: boolean;
  authorization_confirmed?: boolean;
  authorized_at?: string | null;
  target_url?: string | null;
  authorization_notes?: string | null;
  is_synthetic?: boolean;
  created_at: string;
}

export interface DemoDatasetStatusPayload {
  organization_id: string;
  has_synthetic_data: boolean;
  synthetic_total: number;
  live_total: number;
  synthetic_counts: Record<string, number>;
  live_counts: Record<string, number>;
  reserved_ip_ranges: string[];
}

export async function fetchDemoDatasetStatusApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: DemoDatasetStatusPayload; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/demo-dataset/status`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as DemoDatasetStatusPayload };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function seedFullDemoDatasetApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{
  ok: boolean;
  data?: {
    inserted_counts: Record<string, number>;
    status: DemoDatasetStatusPayload;
  };
  error?: string;
}> {
  try {
    const res = await fetch(`${getApiV1Url()}/demo-dataset/seed`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return {
      ok: true,
      data: (await res.json()) as {
        inserted_counts: Record<string, number>;
        status: DemoDatasetStatusPayload;
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function resetFullDemoDatasetApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{
  ok: boolean;
  data?: {
    removed_counts: Record<string, number>;
    immutable_audit_logs_preserved: boolean;
    status: DemoDatasetStatusPayload;
  };
  error?: string;
}> {
  try {
    const res = await fetch(`${getApiV1Url()}/demo-dataset/reset`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
      body: JSON.stringify({ confirm: true }),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return {
      ok: true,
      data: (await res.json()) as {
        removed_counts: Record<string, number>;
        immutable_audit_logs_preserved: boolean;
        status: DemoDatasetStatusPayload;
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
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
    return configured.replace(/\/+$/, "").replace(/(?:\/api\/v1)+$/, "");
  }
  return "http://localhost:8000";
}

export function isApiUrlLoopbackInProduction(): boolean {
  if (typeof window === "undefined") return false;
  const pageHost = window.location.hostname;
  const isLocalPage =
    pageHost === "localhost" || pageHost === "127.0.0.1" || pageHost === "::1";
  if (isLocalPage) return false;
  const baseUrl = getApiBaseUrl();
  return /^https?:\/\/(?:localhost|127\.0\.0\.1|\[\:\:1\])(?::\d+)?(?:\/|$)/i.test(
    baseUrl
  );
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

export type BackendUserErrorKind =
  | "unreachable"
  | "unauthorized"
  | "no_organization"
  | "sync_conflict"
  | "database_unavailable"
  | "error";

export interface BackendUserResult {
  ok: boolean;
  status?: number;
  data?: BackendCurrentUser;
  error?: string;
  errorKind?: BackendUserErrorKind;
}

export async function fetchBackendCurrentUserResult(
  accessToken: string,
  organizationId?: string | null
): Promise<BackendUserResult> {
  try {
    const res = await fetch(`${getApiV1Url()}/auth/me`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) {
      const detail = await parseErrorDetail(res);
      let errorKind: BackendUserErrorKind = "error";
      if (res.status === 401) errorKind = "unauthorized";
      else if (res.status === 403) errorKind = "no_organization";
      else if (res.status === 409) errorKind = "sync_conflict";
      else if (res.status === 503 || res.status === 502 || res.status === 500) {
        errorKind = "database_unavailable";
      }
      return { ok: false, status: res.status, error: detail, errorKind };
    }
    return {
      ok: true,
      status: res.status,
      data: (await res.json()) as BackendCurrentUser,
    };
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Unable to reach FastAPI backend";
    const loopbackHint = isApiUrlLoopbackInProduction()
      ? " (NEXT_PUBLIC_API_URL points to localhost in a production browser.)"
      : "";
    return {
      ok: false,
      error: `${message}${loopbackHint}`,
      errorKind: "unreachable",
    };
  }
}

export async function fetchBackendCurrentUser(
  accessToken: string,
  organizationId?: string | null
): Promise<BackendCurrentUser | null> {
  const result = await fetchBackendCurrentUserResult(accessToken, organizationId);
  return result.ok && result.data ? result.data : null;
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

export interface OrganizationCreateResponse {
  organization_id: string;
  organization_name: string;
  organization_slug: string;
  plan_tier: string;
  role: RoleType;
  created_at: string;
}

export interface OrganizationInvitationRecord {
  id: string;
  organization_id: string;
  organization_name?: string | null;
  organization_slug?: string | null;
  email: string;
  role: RoleType;
  status: "pending" | "accepted" | "revoked" | "expired";
  expires_at: string;
  created_at: string;
  accepted_at?: string | null;
}

export interface OrganizationInvitationCreateResponse extends OrganizationInvitationRecord {
  invite_token: string;
}

export async function createOrganizationApi(
  accessToken: string,
  payload: { name: string; slug?: string }
): Promise<{ ok: boolean; data?: OrganizationCreateResponse; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken),
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationCreateResponse };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchMyInvitationsApi(
  accessToken: string
): Promise<{ ok: boolean; data?: OrganizationInvitationRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations/invitations/mine`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationInvitationRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function acceptInvitationApi(
  accessToken: string,
  payload: { token?: string; invitation_id?: string }
): Promise<{ ok: boolean; data?: OrganizationMemberRecord; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations/invitations/accept`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken),
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationMemberRecord };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function fetchOrganizationInvitationsApi(
  accessToken: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: OrganizationInvitationRecord[]; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations/invitations`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId),
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationInvitationRecord[] };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function createOrganizationInvitationApi(
  accessToken: string,
  payload: { email: string; role: RoleType; expires_in_hours?: number },
  organizationId?: string | null
): Promise<{
  ok: boolean;
  data?: OrganizationInvitationCreateResponse;
  error?: string;
}> {
  try {
    const res = await fetch(`${getApiV1Url()}/organizations/invitations`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId),
      body: JSON.stringify(payload),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return {
      ok: true,
      data: (await res.json()) as OrganizationInvitationCreateResponse,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export async function revokeOrganizationInvitationApi(
  accessToken: string,
  invitationId: string,
  organizationId?: string | null
): Promise<{ ok: boolean; data?: OrganizationInvitationRecord; error?: string }> {
  try {
    const res = await fetch(
      `${getApiV1Url()}/organizations/invitations/${invitationId}`,
      {
        method: "DELETE",
        headers: buildAuthHeaders(accessToken, organizationId),
      }
    );
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as OrganizationInvitationRecord };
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
  organizationId?: string | null,
  isSynthetic?: boolean
): Promise<{ ok: boolean; data?: AssetRecord[]; error?: string }> {
  try {
    const sp = new URLSearchParams();
    if (typeof isSynthetic === "boolean") sp.set("is_synthetic", String(isSynthetic));
    const qs = sp.toString();
    const res = await fetch(`${getApiV1Url()}/assets${qs ? `?${qs}` : ""}`, {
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

// =============================================================================
// Phase 5: Correlation Engine, Alert Management, Incident Lifecycle & Playbooks
// =============================================================================

export type CorrelationRuleType =
  | "failed_auth"
  | "repeated_source"
  | "file_integrity"
  | "high_severity_sensor"
  | "endpoint_suspicious";

export type IncidentLifecycleStatus =
  "new" | "triaged" | "investigating" | "containment_proposed" | "resolved" | "closed";

export interface CorrelationRuleRecord {
  id: string;
  organization_id: string;
  name: string;
  description: string | null;
  rule_type: CorrelationRuleType;
  threshold: number;
  time_window_seconds: number;
  cooldown_seconds: number;
  severity: "info" | "low" | "medium" | "high" | "critical";
  mitre_technique: string | null;
  version: number;
  is_enabled: boolean;
  auto_create_incident: boolean;
  incident_severity: "low" | "medium" | "high" | "critical" | null;
  playbook_key: string | null;
  rule_query: Record<string, unknown>;
  last_triggered_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CorrelationEvaluateResult {
  organization_id: string;
  dataset_mode: DatasetMode;
  evaluated_events: number;
  evaluated_rules: number;
  alerts_created: number;
  alerts_deduplicated: number;
  cooldown_suppressed: number;
  incidents_auto_created: number;
  matches: Array<{
    rule_id: string;
    rule_name: string;
    rule_type: string;
    rule_version: number;
    entity_key: string;
    matched_event_count: number;
    action: "alert_created" | "deduplicated" | "cooldown_suppressed";
    alert_id: string;
    incident_id: string | null;
    incident_case_number: string | null;
  }>;
}

export interface AlertRecord {
  id: string;
  organization_id: string;
  asset_id: string | null;
  event_id: string | null;
  rule_id: string | null;
  rule_version: number;
  source: string;
  alert_category: string;
  title: string;
  description: string | null;
  severity: string;
  status: string;
  confidence_score: number;
  ml_anomaly_score: number | null;
  dedup_key: string | null;
  linked_event_ids: string[];
  assigned_to: string | null;
  assigned_to_name: string | null;
  analyst_notes: string | null;
  is_false_positive: boolean;
  false_positive_reason: string | null;
  is_synthetic: boolean;
  detected_at: string;
  updated_at: string | null;
}

export interface AlertDetailRecord extends AlertRecord {
  rule_name: string | null;
  linked_events: Array<{
    id: string;
    timestamp: string;
    source: string;
    hostname: string | null;
    source_ip: string | null;
    destination_ip: string | null;
    event_category: string;
    severity: string;
    description: string;
    is_synthetic: boolean;
  }>;
  linked_incidents: Array<{
    id: string;
    case_number: string;
    title: string;
    severity: string;
    status: string;
  }>;
}

export interface IncidentRecord {
  id: string;
  organization_id: string;
  case_number: string;
  title: string;
  summary: string | null;
  severity: "low" | "medium" | "high" | "critical";
  status: IncidentLifecycleStatus;
  assigned_to: string | null;
  assigned_to_name: string | null;
  created_by: string | null;
  source_alert_id: string | null;
  correlation_rule_id: string | null;
  linked_alerts_count: number;
  is_synthetic: boolean;
  resolved_at: string | null;
  closed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface IncidentTimelineEntry {
  id: string;
  incident_id: string;
  actor_id: string | null;
  actor_name: string | null;
  event_type: string;
  description: string;
  metadata: Record<string, unknown>;
  occurred_at: string;
}

export interface InvestigationNoteRecord {
  id: string;
  incident_id: string;
  author_id: string | null;
  author_name: string | null;
  content: string;
  is_pinned: boolean;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRefRecord {
  id: string;
  title: string;
  artifact_type: string;
  reference: string;
  sha256_hash: string | null;
  notes: string | null;
  attached_by?: string | null;
  attached_at: string;
}

export interface ResponsePlaybookStep {
  step_number: number;
  title: string;
  action_type: string;
  description: string;
  requires_approval: boolean;
}

export interface ResponsePlaybookRecord {
  id: string;
  organization_id: string;
  playbook_key: string;
  name: string;
  category:
    | "suspicious_authentication"
    | "file_integrity"
    | "phishing_indicators"
    | "unusual_network_activity";
  description: string;
  steps: ResponsePlaybookStep[];
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface PlaybookExecutionRecord {
  id: string;
  incident_id: string;
  playbook_key: string;
  action_name: string;
  target: string | null;
  execution_mode: "simulated" | "approved_action";
  status: "simulated_completed" | "pending_approval" | "approved_executed" | "rejected";
  requires_human_approval: boolean;
  approved_by: string | null;
  approved_by_name: string | null;
  approved_at: string | null;
  executed_by: string | null;
  executed_by_name: string | null;
  result_summary: string;
  safety_notice: string;
  created_at: string;
}

export interface IncidentAuditLogRecord {
  id: string;
  organization_id: string;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface IncidentDetailRecord extends IncidentRecord {
  resolution_summary: string | null;
  post_incident_review: string | null;
  root_cause: string | null;
  lessons_learned: string | null;
  evidence_refs: EvidenceRefRecord[];
  allowed_transitions: IncidentLifecycleStatus[];
  linked_alerts: AlertRecord[];
  timeline: IncidentTimelineEntry[];
  notes: InvestigationNoteRecord[];
  playbook_executions: PlaybookExecutionRecord[];
  audit_history: IncidentAuditLogRecord[];
}

export interface IncidentMetricsRecord {
  total: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  simulated_containments_count: number;
  pending_approvals_count: number;
}

async function apiJsonRequest<T>(
  url: string,
  method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE",
  accessToken: string,
  organizationId?: string | null,
  body?: unknown
): Promise<{ ok: boolean; data?: T; error?: string }> {
  try {
    const res = await fetch(url, {
      method,
      headers: buildAuthHeaders(accessToken, organizationId),
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
    if (!res.ok) {
      return { ok: false, error: await parseErrorDetail(res) };
    }
    return { ok: true, data: (await res.json()) as T };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

export function fetchCorrelationRulesApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<CorrelationRuleRecord[]>(
    `${getApiV1Url()}/correlation/rules`,
    "GET",
    accessToken,
    organizationId
  );
}

export function createCorrelationRuleApi(
  accessToken: string,
  payload: {
    name: string;
    description?: string;
    rule_type: CorrelationRuleType;
    threshold: number;
    time_window_seconds: number;
    cooldown_seconds: number;
    severity: "info" | "low" | "medium" | "high" | "critical";
    mitre_technique?: string;
    is_enabled: boolean;
    auto_create_incident: boolean;
    incident_severity?: "low" | "medium" | "high" | "critical";
    playbook_key?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<CorrelationRuleRecord>(
    `${getApiV1Url()}/correlation/rules`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function updateCorrelationRuleApi(
  accessToken: string,
  ruleId: string,
  payload: Partial<{
    name: string;
    description: string;
    threshold: number;
    time_window_seconds: number;
    cooldown_seconds: number;
    severity: "info" | "low" | "medium" | "high" | "critical";
    is_enabled: boolean;
    auto_create_incident: boolean;
    incident_severity: "low" | "medium" | "high" | "critical";
  }>,
  organizationId?: string | null
) {
  return apiJsonRequest<CorrelationRuleRecord>(
    `${getApiV1Url()}/correlation/rules/${ruleId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function evaluateCorrelationApi(
  accessToken: string,
  payload: { dataset_mode: DatasetMode; lookback_hours?: number },
  organizationId?: string | null
) {
  return apiJsonRequest<CorrelationEvaluateResult>(
    `${getApiV1Url()}/correlation/evaluate`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchPlaybooksApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<ResponsePlaybookRecord[]>(
    `${getApiV1Url()}/playbooks`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchAlertsApi(
  accessToken: string,
  params: {
    q?: string;
    severity?: string;
    status?: string;
    is_synthetic?: boolean;
  } = {},
  organizationId?: string | null
) {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.severity && params.severity !== "all") sp.set("severity", params.severity);
  if (params.status && params.status !== "all") sp.set("status", params.status);
  if (params.is_synthetic !== undefined) {
    sp.set("is_synthetic", String(params.is_synthetic));
  }
  const qs = sp.toString();
  return apiJsonRequest<AlertRecord[]>(
    `${getApiV1Url()}/alerts${qs ? `?${qs}` : ""}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchAlertDetailApi(
  accessToken: string,
  alertId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<AlertDetailRecord>(
    `${getApiV1Url()}/alerts/${alertId}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function updateAlertApi(
  accessToken: string,
  alertId: string,
  payload: {
    status?: string;
    assigned_to?: string | null;
    unassign?: boolean;
    analyst_notes?: string;
    is_false_positive?: boolean;
    false_positive_reason?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<AlertRecord>(
    `${getApiV1Url()}/alerts/${alertId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function escalateAlertToIncidentApi(
  accessToken: string,
  alertId: string,
  payload: {
    title?: string;
    summary?: string;
    severity?: "low" | "medium" | "high" | "critical";
  } = {},
  organizationId?: string | null
) {
  return apiJsonRequest<IncidentRecord>(
    `${getApiV1Url()}/alerts/${alertId}/escalate-incident`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchIncidentMetricsApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<IncidentMetricsRecord>(
    `${getApiV1Url()}/incidents/metrics`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchIncidentsApi(
  accessToken: string,
  params: { q?: string; severity?: string; status?: string; is_synthetic?: boolean } = {},
  organizationId?: string | null
) {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.severity && params.severity !== "all") sp.set("severity", params.severity);
  if (params.status && params.status !== "all") sp.set("status", params.status);
  if (typeof params.is_synthetic === "boolean") {
    sp.set("is_synthetic", String(params.is_synthetic));
  }
  const qs = sp.toString();
  return apiJsonRequest<IncidentRecord[]>(
    `${getApiV1Url()}/incidents${qs ? `?${qs}` : ""}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function createIncidentApi(
  accessToken: string,
  payload: {
    case_number?: string;
    title: string;
    summary?: string;
    severity: "low" | "medium" | "high" | "critical";
    category?: string;
    affected_asset?: string;
    detection_source?: string;
    investigation_notes?: string;
    tags?: string[];
    assigned_to?: string | null;
    alert_ids?: string[];
  },
  organizationId?: string | null
) {
  return apiJsonRequest<IncidentRecord>(
    `${getApiV1Url()}/incidents`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchIncidentDetailApi(
  accessToken: string,
  incidentId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<IncidentDetailRecord>(
    `${getApiV1Url()}/incidents/${incidentId}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function updateIncidentApi(
  accessToken: string,
  incidentId: string,
  payload: {
    status?: IncidentLifecycleStatus;
    severity?: "low" | "medium" | "high" | "critical";
    summary?: string;
    assigned_to?: string | null;
    unassign?: boolean;
    resolution_summary?: string;
    post_incident_review?: string;
    root_cause?: string;
    lessons_learned?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<IncidentRecord>(
    `${getApiV1Url()}/incidents/${incidentId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function linkIncidentAlertsApi(
  accessToken: string,
  incidentId: string,
  alertIds: string[],
  organizationId?: string | null
) {
  return apiJsonRequest<{ linked_count: number }>(
    `${getApiV1Url()}/incidents/${incidentId}/alerts`,
    "POST",
    accessToken,
    organizationId,
    { alert_ids: alertIds }
  );
}

export function addIncidentNoteApi(
  accessToken: string,
  incidentId: string,
  payload: { content: string; is_pinned?: boolean },
  organizationId?: string | null
) {
  return apiJsonRequest<InvestigationNoteRecord>(
    `${getApiV1Url()}/incidents/${incidentId}/notes`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function addIncidentEvidenceApi(
  accessToken: string,
  incidentId: string,
  payload: {
    title: string;
    artifact_type:
      | "pcap"
      | "memory_dump"
      | "disk_image"
      | "log_bundle"
      | "zap_report"
      | "event_ref"
      | "other";
    reference: string;
    sha256_hash?: string;
    notes?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<{ evidence_refs: EvidenceRefRecord[] }>(
    `${getApiV1Url()}/incidents/${incidentId}/evidence`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function executePlaybookApi(
  accessToken: string,
  incidentId: string,
  playbookKey: string,
  payload: {
    target?: string;
    execution_mode: "simulated" | "request_approval";
    notes?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<PlaybookExecutionRecord>(
    `${getApiV1Url()}/incidents/${incidentId}/playbooks/${playbookKey}/execute`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function approveContainmentApi(
  accessToken: string,
  incidentId: string,
  executionId: string,
  payload: { approved: boolean; approval_notes?: string },
  organizationId?: string | null
) {
  return apiJsonRequest<PlaybookExecutionRecord>(
    `${getApiV1Url()}/incidents/${incidentId}/containment/${executionId}/approve`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export interface IntegrationRecord {
  id: string;
  organization_id: string;
  provider: string;
  endpoint_url: string | null;
  is_enabled: boolean;
  config: Record<string, unknown>;
  updated_at: string;
}

export function createAssetApi(
  accessToken: string,
  payload: {
    hostname: string;
    ip_address: string;
    os_family?: string;
    asset_type: "server" | "workstation" | "firewall" | "container" | "web_app" | "cloud";
    criticality: "low" | "medium" | "high" | "critical";
    target_url?: string;
    ownership_confirmed?: boolean;
    authorization_confirmed?: boolean;
    authorization_notes?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<AssetRecord>(
    `${getApiV1Url()}/assets`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function registerAgentApi(
  accessToken: string,
  payload: {
    agent_name: string;
    agent_type: "wazuh" | "snort" | "custom";
    external_agent_id: string;
    asset_id?: string | null;
    version?: string;
    status?: "online" | "warning" | "offline" | "isolated";
  },
  organizationId?: string | null
) {
  return apiJsonRequest<AgentRecord>(
    `${getApiV1Url()}/agents`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchAuditLogsApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<IncidentAuditLogRecord[]>(
    `${getApiV1Url()}/audit-logs`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchIntegrationsApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<IntegrationRecord[]>(
    `${getApiV1Url()}/integrations`,
    "GET",
    accessToken,
    organizationId
  );
}

export function upsertIntegrationApi(
  accessToken: string,
  provider: string,
  payload: {
    endpoint_url?: string | null;
    is_enabled: boolean;
    config?: Record<string, unknown>;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<IntegrationRecord>(
    `${getApiV1Url()}/integrations/${provider}`,
    "PUT",
    accessToken,
    organizationId,
    payload
  );
}

// =============================================================================
// Phase 6: Digital Forensics, Evidence Integrity, Custody & ReportLab PDF
// =============================================================================

export interface ForensicCaseRecord {
  id: string;
  organization_id: string;
  incident_id: string;
  incident_case_number: string | null;
  incident_title: string | null;
  case_number: string;
  title: string;
  summary: string | null;
  priority: "low" | "medium" | "high" | "critical";
  status: "open" | "in_analysis" | "verified" | "reported" | "closed";
  lead_examiner_id: string | null;
  lead_examiner_name: string | null;
  evidence_count: number;
  verified_evidence_count: number;
  mismatch_evidence_count: number;
  created_at: string;
  updated_at: string;
}

export interface EvidenceFileRecord {
  id: string;
  organization_id: string;
  case_id: string | null;
  incident_id: string;
  original_filename: string;
  storage_location: string;
  artifact_type: string;
  category: string;
  mime_type: string | null;
  file_size_bytes: number;
  sha256_hash: string;
  uploaded_by: string | null;
  uploaded_by_name: string | null;
  collection_timestamp: string;
  integrity_status: "verified" | "mismatch" | "pending" | "unavailable";
  last_verified_at: string | null;
}

export interface ChainOfCustodyEntry {
  id: string;
  evidence_file_id: string;
  actor_id: string | null;
  actor_name: string | null;
  action: string;
  notes: string | null;
  previous_hash: string;
  current_hash: string;
  recorded_at: string;
}

export interface EvidenceAccessLogEntry {
  id: string;
  evidence_file_id: string;
  actor_id: string | null;
  actor_name: string | null;
  access_type: string;
  ip_address: string | null;
  details: Record<string, unknown>;
  accessed_at: string;
}

export interface EvidenceDetailRecord extends EvidenceFileRecord {
  metadata: Record<string, unknown>;
  custody_chain_valid: boolean;
  custody_chain_issues: string[];
  chain_of_custody: ChainOfCustodyEntry[];
  access_history: EvidenceAccessLogEntry[];
}

export interface EvidenceVerificationResult {
  evidence_id: string;
  original_filename: string;
  integrity_status: "verified" | "mismatch" | "unavailable";
  hash_matched: boolean;
  custody_chain_valid: boolean;
  expected_sha256: string;
  recomputed_sha256: string | null;
  custody_chain_issues: string[];
  verified_at: string;
  message: string;
}

export interface EvidenceSignedUrlRecord {
  evidence_id: string;
  bucket: string;
  scoped_path: string;
  expires_in_seconds: number;
  signed_url: string;
}

export interface ReconstructedTimelineEvent {
  timestamp: string;
  source: string;
  event_type: string;
  description: string;
  reference_id: string | null;
}

export interface ForensicNoteRecord {
  id: string;
  incident_id: string;
  forensic_case_id: string | null;
  author_id: string | null;
  author_name: string | null;
  content: string;
  is_pinned: boolean;
  created_at: string;
}

export interface ForensicReportRecord {
  id: string;
  organization_id: string;
  forensic_case_id: string | null;
  incident_id: string | null;
  title: string;
  report_type: string;
  storage_bucket: string;
  storage_path: string;
  generated_by: string | null;
  generated_by_name: string | null;
  status: string;
  created_at: string;
  download_endpoint: string;
  academic_disclaimer: string;
}

export interface ForensicCaseDetailRecord extends ForensicCaseRecord {
  findings: string | null;
  limitations: string | null;
  recommendations: string | null;
  reconstructed_timeline: ReconstructedTimelineEvent[];
  evidence_files: EvidenceFileRecord[];
  notes: ForensicNoteRecord[];
  reports: ForensicReportRecord[];
}

export function fetchForensicCasesApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicCaseRecord[]>(
    `${getApiV1Url()}/forensics/cases`,
    "GET",
    accessToken,
    organizationId
  );
}

export function createForensicCaseApi(
  accessToken: string,
  payload: {
    incident_id: string;
    case_number?: string;
    title: string;
    summary?: string;
    priority?: "low" | "medium" | "high" | "critical";
    lead_examiner_id?: string | null;
    findings?: string;
    limitations?: string;
    recommendations?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicCaseRecord>(
    `${getApiV1Url()}/forensics/cases`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchForensicCaseDetailApi(
  accessToken: string,
  caseId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicCaseDetailRecord>(
    `${getApiV1Url()}/forensics/cases/${caseId}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function updateForensicCaseApi(
  accessToken: string,
  caseId: string,
  payload: Partial<{
    status: "open" | "in_analysis" | "verified" | "reported" | "closed";
    priority: "low" | "medium" | "high" | "critical";
    title: string;
    summary: string;
    findings: string;
    limitations: string;
    recommendations: string;
  }>,
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicCaseRecord>(
    `${getApiV1Url()}/forensics/cases/${caseId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function addForensicNoteApi(
  accessToken: string,
  caseId: string,
  payload: { content: string; is_pinned?: boolean },
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicNoteRecord>(
    `${getApiV1Url()}/forensics/cases/${caseId}/notes`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function reconstructForensicTimelineApi(
  accessToken: string,
  caseId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ReconstructedTimelineEvent[]>(
    `${getApiV1Url()}/forensics/cases/${caseId}/reconstruct-timeline`,
    "POST",
    accessToken,
    organizationId
  );
}

export function generateForensicReportApi(
  accessToken: string,
  caseId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ForensicReportRecord>(
    `${getApiV1Url()}/forensics/cases/${caseId}/report`,
    "POST",
    accessToken,
    organizationId
  );
}

export async function downloadForensicReportBlobApi(
  accessToken: string,
  reportId: string,
  organizationId?: string | null
): Promise<{ ok: boolean; blob?: Blob; error?: string }> {
  try {
    const res = await fetch(`${getApiV1Url()}/forensics/reports/${reportId}/download`, {
      method: "GET",
      headers: buildAuthHeaders(accessToken, organizationId, false),
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, blob: await res.blob() };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Download failed",
    };
  }
}

export function fetchEvidenceListApi(
  accessToken: string,
  params: {
    case_id?: string;
    incident_id?: string;
    category?: string;
    integrity_status?: string;
    q?: string;
  } = {},
  organizationId?: string | null
) {
  const sp = new URLSearchParams();
  if (params.case_id) sp.set("case_id", params.case_id);
  if (params.incident_id) sp.set("incident_id", params.incident_id);
  if (params.category && params.category !== "all") sp.set("category", params.category);
  if (params.integrity_status && params.integrity_status !== "all")
    sp.set("integrity_status", params.integrity_status);
  if (params.q) sp.set("q", params.q);
  const qs = sp.toString();
  return apiJsonRequest<EvidenceFileRecord[]>(
    `${getApiV1Url()}/evidence${qs ? `?${qs}` : ""}`,
    "GET",
    accessToken,
    organizationId
  );
}

export async function uploadEvidenceFileApi(
  accessToken: string,
  payload: {
    file: File;
    case_id?: string;
    incident_id?: string;
    category?: string;
    notes?: string;
  },
  organizationId?: string | null
): Promise<{ ok: boolean; data?: EvidenceFileRecord; error?: string }> {
  try {
    const formData = new FormData();
    formData.append("file", payload.file);
    if (payload.case_id) formData.append("case_id", payload.case_id);
    if (payload.incident_id) formData.append("incident_id", payload.incident_id);
    if (payload.category) formData.append("category", payload.category);
    if (payload.notes) formData.append("notes", payload.notes);

    const res = await fetch(`${getApiV1Url()}/evidence/upload`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId, false),
      body: formData,
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return { ok: true, data: (await res.json()) as EvidenceFileRecord };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Upload failed",
    };
  }
}

export function fetchEvidenceDetailApi(
  accessToken: string,
  evidenceId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<EvidenceDetailRecord>(
    `${getApiV1Url()}/evidence/${evidenceId}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function verifyEvidenceIntegrityApi(
  accessToken: string,
  evidenceId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<EvidenceVerificationResult>(
    `${getApiV1Url()}/evidence/${evidenceId}/verify`,
    "POST",
    accessToken,
    organizationId
  );
}

export function appendCustodyTransferApi(
  accessToken: string,
  evidenceId: string,
  payload: { action: string; notes: string },
  organizationId?: string | null
) {
  return apiJsonRequest<ChainOfCustodyEntry>(
    `${getApiV1Url()}/evidence/${evidenceId}/custody`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function issueEvidenceSignedUrlApi(
  accessToken: string,
  evidenceId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<EvidenceSignedUrlRecord>(
    `${getApiV1Url()}/evidence/${evidenceId}/signed-url`,
    "POST",
    accessToken,
    organizationId
  );
}

// =============================================================================
// Phase 7: Wazuh SIEM, Snort IDS & Network Monitoring API Types and Helpers
// =============================================================================

export interface IntegrationSyncLogRecord {
  id: string;
  provider: string;
  sync_mode: string;
  status: string;
  events_received: number;
  events_inserted: number;
  duplicates_skipped: number;
  agents_synced: number;
  vulnerabilities_synced: number;
  cursor_timestamp: string | null;
  error_message: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface IntegrationConnectorStatusRecord {
  provider: string;
  display_name: string;
  is_enabled: boolean;
  endpoint_url: string | null;
  secondary_url: string | null;
  connection_status: "healthy" | "configured" | "not_configured" | "error";
  tls_mode: "custom_ca" | "system_ca" | "not_applicable";
  tls_ca_configured: boolean;
  credentials_configured: boolean;
  polling_interval_seconds: number;
  last_sync_at: string | null;
  last_cursor_ts: string | null;
  last_sync_mode: string | null;
  last_error: string | null;
  stats: Record<string, number>;
  severity_mapping: Record<string, string>;
  config: Record<string, unknown>;
  recent_logs: IntegrationSyncLogRecord[];
}

export interface WazuhSyncResponseRecord {
  provider: string;
  status: "success" | "partial" | "error";
  sync_mode: "health_check" | "live_api" | "sample_fallback";
  indexer_status: string;
  server_api_status: string;
  tls_mode: string;
  events_received: number;
  events_inserted: number;
  duplicates_skipped: number;
  agents_synced: number;
  vulnerabilities_synced: number;
  alerts_created: number;
  incidents_created: number;
  cursor_timestamp: string | null;
  message: string;
  error_message: string | null;
}

export interface SnortSyncResponseRecord {
  provider: string;
  status: "success" | "error";
  sync_mode: "manual_ingest" | "sample_fallback";
  events_received: number;
  events_inserted: number;
  duplicates_skipped: number;
  alerts_created: number;
  incidents_created: number;
  applied_severity_map: Record<string, string>;
  message: string;
  error_message: string | null;
}

export interface VulnerabilityFindingRecord {
  id: string;
  asset_id: string | null;
  hostname: string | null;
  cve_id: string;
  package_name: string | null;
  cvss_score: number | null;
  severity: string;
  status: string;
  discovered_by: string;
  discovered_at: string;
}

export interface NetworkAssetRecord {
  id: string;
  hostname: string;
  ip_address: string;
  os_family: string | null;
  asset_type: string;
  criticality: string;
  status: string;
  agent_count: number;
}

export interface NetworkAgentRecord {
  id: string;
  asset_id: string | null;
  agent_name: string;
  agent_type: string;
  external_agent_id: string;
  version: string | null;
  status: string;
  last_heartbeat_at: string | null;
  os_name: string | null;
  ip_address: string | null;
}

export interface NetworkTopologyNodeRecord {
  id: string;
  label: string;
  node_type: "asset" | "sensor" | "external_ip" | "internal_ip";
  ip_address: string | null;
  status: string;
  criticality: string | null;
  event_count: number;
}

export interface NetworkTopologyEdgeRecord {
  source: string;
  target: string;
  relation: "monitors" | "observed_traffic";
  protocol: string | null;
  event_count: number;
  max_severity: string;
}

export interface ObservedNetworkEventRecord {
  id: string;
  source: string;
  hostname: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  protocol: string | null;
  event_category: string | null;
  severity: string;
  rule_id: string | null;
  description: string | null;
  ingest_source_type: string;
  occurred_at: string;
}

export interface NetworkOverviewRecord {
  dataset_mode: "live" | "demo";
  has_live_sensor_telemetry: boolean;
  has_imported_sample_telemetry: boolean;
  monitoring_notice: string;
  summary: {
    total_assets: number;
    total_agents: number;
    online_agents: number;
    offline_agents: number;
    observed_network_events: number;
    total_events_analyzed: number;
    snort_sensor_active: boolean;
    wazuh_manager_active: boolean;
    observed_edges: number;
  };
  assets: NetworkAssetRecord[];
  agents: NetworkAgentRecord[];
  sensor_health: Array<{
    sensor_type: string;
    total: number;
    online: number;
    degraded: number;
    offline: number;
  }>;
  protocol_distribution: Array<{ protocol: string; count: number }>;
  event_trends: Array<{ bucket: string; total: number; high_critical: number }>;
  observed_events: ObservedNetworkEventRecord[];
  topology_nodes: NetworkTopologyNodeRecord[];
  topology_edges: NetworkTopologyEdgeRecord[];
}

export function fetchIntegrationsStatusApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<IntegrationConnectorStatusRecord[]>(
    `${getApiV1Url()}/integrations/status`,
    "GET",
    accessToken,
    organizationId
  );
}

export function updateIntegrationConfigApi(
  accessToken: string,
  provider: string,
  payload: {
    is_enabled: boolean;
    endpoint_url?: string | null;
    polling_interval_seconds: number;
    severity_mapping?: Record<string, string>;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<IntegrationConnectorStatusRecord>(
    `${getApiV1Url()}/integrations/${provider}/config`,
    "PUT",
    accessToken,
    organizationId,
    payload
  );
}

export function testWazuhConnectionApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<WazuhSyncResponseRecord>(
    `${getApiV1Url()}/integrations/wazuh/test`,
    "POST",
    accessToken,
    organizationId
  );
}

export function syncWazuhLiveApi(
  accessToken: string,
  payload: {
    max_events?: number;
    sync_agents?: boolean;
    sync_vulnerabilities?: boolean;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<WazuhSyncResponseRecord>(
    `${getApiV1Url()}/integrations/wazuh/sync`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function importWazuhSampleApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<WazuhSyncResponseRecord>(
    `${getApiV1Url()}/integrations/wazuh/import-sample`,
    "POST",
    accessToken,
    organizationId
  );
}

export function ingestSnortAlertsApi(
  accessToken: string,
  payload: {
    raw_content: string;
    log_format?: "auto" | "json" | "fast";
    ingest_source_type?: "live" | "imported";
  },
  organizationId?: string | null
) {
  return apiJsonRequest<SnortSyncResponseRecord>(
    `${getApiV1Url()}/integrations/snort/ingest`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function importSnortSampleApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<SnortSyncResponseRecord>(
    `${getApiV1Url()}/integrations/snort/import-sample`,
    "POST",
    accessToken,
    organizationId
  );
}

export function fetchVulnerabilitiesApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<VulnerabilityFindingRecord[]>(
    `${getApiV1Url()}/integrations/vulnerabilities`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchNetworkOverviewApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<NetworkOverviewRecord>(
    `${getApiV1Url()}/network/overview?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

// =============================================================================
// Phase 8: ML Threat Detection API Types and Helpers
// =============================================================================

export interface MLModelInfoRecord {
  id: string | null;
  name: string;
  version: string;
  algorithm: string;
  model_type: "supervised_classification" | "anomaly_detection";
  dataset_name: string;
  artifact_path: string;
  artifact_available: boolean;
  is_active: boolean;
  trained_at: string | null;
  feature_count: number;
  feature_schema: Array<{ name: string; dtype: string; kind: string; required: string }>;
  limitations: string[];
}

export interface MLConfusionMatrix {
  tn: number;
  fp: number;
  fn: number;
  tp: number;
}

export interface MLRocPoint {
  fpr: number;
  tpr: number;
  threshold: number;
}

export interface MLFeatureImportance {
  feature: string;
  importance: number;
}

export interface MLAnomalyDistributionBin {
  bin_label: string;
  min_score: number;
  max_score: number;
  normal_count: number;
  attack_count: number;
}

export interface MLModelMetricsBlock {
  model_name: string;
  version: string;
  algorithm: string;
  model_type: string;
  dataset_name: string;
  artifact_path: string;
  trained_at: string;
  limitations: string[];
  metrics: {
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc: number | null;
    false_positive_rate: number;
    confusion_matrix: MLConfusionMatrix;
    roc_curve: MLRocPoint[];
    feature_importance: MLFeatureImportance[];
    training_duration_seconds: number;
    test_samples: number;
    train_samples?: number;
    selected_hyperparameters?: Record<string, unknown>;
    anomaly_score_threshold?: number;
    anomaly_score_distribution?: MLAnomalyDistributionBin[];
  };
}

export interface MLMetricsReportRecord {
  artifacts_ready: boolean;
  dataset: Record<string, unknown>;
  models: {
    random_forest?: MLModelMetricsBlock;
    isolation_forest?: MLModelMetricsBlock;
  };
  sample_flow_records: {
    normal_sample?: Record<string, string | number>;
    attack_sample?: Record<string, string | number>;
  };
  notice: string | null;
}

export interface MLPredictionRecord {
  id: string;
  organization_id: string;
  model_id: string | null;
  event_id: string | null;
  model_name: string | null;
  model_version: string | null;
  prediction_type: "classification" | "anomaly" | "unsupported";
  predicted_label: string | null;
  attack_probability: number | null;
  anomaly_score: number;
  is_anomaly: boolean;
  input_reference: string | null;
  evaluation_status: "evaluated" | "not_evaluated";
  not_evaluated_reason: string | null;
  rule_based_severity: string | null;
  feature_contributions: Record<string, unknown>;
  predicted_at: string;
}

export interface MLBatchPredictionResponseRecord {
  model_name: string;
  model_version: string;
  prediction_type: "classification" | "anomaly";
  total_records: number;
  flagged_count: number;
  predictions: MLPredictionRecord[];
  advisory_notice: string;
}

export function fetchMlModelsApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<MLModelInfoRecord[]>(
    `${getApiV1Url()}/ml/models`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchMlMetricsApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<MLMetricsReportRecord>(
    `${getApiV1Url()}/ml/metrics`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchMlPredictionsApi(
  accessToken: string,
  organizationId?: string | null,
  limit: number = 50
) {
  return apiJsonRequest<MLPredictionRecord[]>(
    `${getApiV1Url()}/ml/predictions?limit=${limit}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function runMlPredictApi(
  accessToken: string,
  records: Array<Record<string, string | number>>,
  inputReferences?: string[],
  organizationId?: string | null
) {
  return apiJsonRequest<MLBatchPredictionResponseRecord>(
    `${getApiV1Url()}/ml/predict`,
    "POST",
    accessToken,
    organizationId,
    { records, input_references: inputReferences }
  );
}

export function runMlAnomalyApi(
  accessToken: string,
  records: Array<Record<string, string | number>>,
  inputReferences?: string[],
  organizationId?: string | null
) {
  return apiJsonRequest<MLBatchPredictionResponseRecord>(
    `${getApiV1Url()}/ml/anomaly`,
    "POST",
    accessToken,
    organizationId,
    { records, input_references: inputReferences }
  );
}

export async function uploadMlCsvBatchApi(
  accessToken: string,
  file: File,
  mode: "classification" | "anomaly" = "classification",
  organizationId?: string | null
): Promise<{ ok: boolean; data?: MLBatchPredictionResponseRecord; error?: string }> {
  try {
    const formData = new FormData();
    formData.append("file", file);
    const res = await fetch(`${getApiV1Url()}/ml/predict-csv?mode=${mode}`, {
      method: "POST",
      headers: buildAuthHeaders(accessToken, organizationId, false),
      body: formData,
    });
    if (!res.ok) return { ok: false, error: await parseErrorDetail(res) };
    return {
      ok: true,
      data: (await res.json()) as MLBatchPredictionResponseRecord,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "CSV upload failed",
    };
  }
}

export function evaluateSiemEventMlApi(
  accessToken: string,
  eventId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<MLPredictionRecord>(
    `${getApiV1Url()}/ml/evaluate-siem-event/${eventId}`,
    "POST",
    accessToken,
    organizationId
  );
}

// =============================================================================
// Phase 9: Cyber Threat Intelligence & Authorized Vulnerability Assessment
// =============================================================================

export type CtiIndicatorType = "ipv4" | "ipv6" | "domain" | "sha256" | "cve";
export type CtiProviderName = "virustotal" | "abuseipdb" | "nvd" | "mitre_attack";

export interface CtiProviderResultRecord {
  id: string | null;
  provider: CtiProviderName;
  indicator_value: string;
  indicator_type: CtiIndicatorType;
  status: "hit" | "clean" | "not_found" | "rate_limited" | "unconfigured" | "error";
  risk_score: number | null;
  severity: string | null;
  source_attribution: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  summary: string;
  from_cache: boolean;
  cached_until: string | null;
  last_updated_at: string;
  raw_summary: Record<string, unknown>;
}

export interface CtiLookupResponseRecord {
  indicator_value: string;
  indicator_type: CtiIndicatorType;
  results: CtiProviderResultRecord[];
  saved_ioc_id: string | null;
}

export interface ThreatIndicatorRecord {
  id: string;
  organization_id: string;
  indicator_value: string;
  indicator_type: string;
  category: string;
  confidence: number;
  threat_actor: string | null;
  source: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  summary: string | null;
  enrichment_data: Record<string, unknown>;
  is_active: boolean;
  is_synthetic: boolean;
  last_checked_at: string | null;
  first_seen_at: string;
  last_seen_at: string;
}

export interface MitreTechniqueRecord {
  technique_id: string;
  name: string;
  tactic: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  description: string;
  mitigations: string;
  observed_events_count: number;
  linked_iocs_count: number;
}

export interface NvdCveSearchResponseRecord {
  status: string;
  message: string;
  items: Array<{
    cve_id: string;
    cvss_score: number | null;
    cvss_severity: string;
    published?: string;
    description: string;
  }>;
}

export interface ScanJobRecord {
  id: string;
  organization_id: string;
  asset_id: string | null;
  hostname: string | null;
  tool: string;
  target: string;
  profile: string;
  status: string;
  authorization_status: string;
  findings_count: number;
  findings_summary: Record<string, unknown>;
  approval_notes: string | null;
  is_synthetic: boolean;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface VulnerabilityDetailRecord {
  id: string;
  organization_id: string;
  asset_id: string | null;
  scan_job_id: string | null;
  hostname: string | null;
  cve_id: string;
  title: string | null;
  description: string | null;
  remediation: string | null;
  port: number | null;
  service_name: string | null;
  package_name: string | null;
  cvss_score: number | null;
  severity: "info" | "low" | "medium" | "high" | "critical";
  status: "open" | "patching" | "mitigated" | "accepted_risk";
  discovered_by: string;
  is_synthetic: boolean;
  discovered_at: string;
  updated_at: string;
}

export interface VulnerabilityPdfReportRecord {
  report_id: string;
  title: string;
  storage_path: string;
  findings_included: number;
  signed_url: string | null;
  created_at: string;
}

export function lookupCtiIndicatorApi(
  accessToken: string,
  payload: {
    indicator_value: string;
    indicator_type: CtiIndicatorType;
    providers?: CtiProviderName[];
    force_refresh?: boolean;
    save_as_ioc?: boolean;
    category?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<CtiLookupResponseRecord>(
    `${getApiV1Url()}/cti/lookup`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchCtiHistoryApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<CtiProviderResultRecord[]>(
    `${getApiV1Url()}/cti/history?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchIocsApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<ThreatIndicatorRecord[]>(
    `${getApiV1Url()}/cti/iocs?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function createIocApi(
  accessToken: string,
  payload: {
    indicator_value: string;
    indicator_type: string;
    category: string;
    confidence: number;
    threat_actor?: string;
    mitre_tactic?: string;
    mitre_technique?: string;
    summary?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<ThreatIndicatorRecord>(
    `${getApiV1Url()}/cti/iocs`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function updateIocApi(
  accessToken: string,
  iocId: string,
  payload: { is_active?: boolean; confidence?: number; category?: string },
  organizationId?: string | null
) {
  return apiJsonRequest<ThreatIndicatorRecord>(
    `${getApiV1Url()}/cti/iocs/${iocId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function searchNvdCvesApi(
  accessToken: string,
  query: string,
  organizationId?: string | null
) {
  return apiJsonRequest<NvdCveSearchResponseRecord>(
    `${getApiV1Url()}/cti/cves?q=${encodeURIComponent(query)}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchMitreMatrixApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<MitreTechniqueRecord[]>(
    `${getApiV1Url()}/cti/mitre?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function authorizeAssetApi(
  accessToken: string,
  assetId: string,
  payload: {
    ownership_confirmed: boolean;
    authorization_confirmed: boolean;
    target_url?: string | null;
    authorization_notes?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<AssetRecord>(
    `${getApiV1Url()}/assessment/assets/${assetId}/authorize`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchScanJobsApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<ScanJobRecord[]>(
    `${getApiV1Url()}/assessment/scans?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function requestScanApi(
  accessToken: string,
  payload: {
    asset_id: string;
    tool: "nmap" | "owasp_zap" | "header_inspect" | "tls_inspect";
    profile?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<ScanJobRecord>(
    `${getApiV1Url()}/assessment/scans/request`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function approveScanApi(
  accessToken: string,
  scanId: string,
  decision: "approved" | "rejected",
  notes?: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ScanJobRecord>(
    `${getApiV1Url()}/assessment/scans/${scanId}/approve`,
    "POST",
    accessToken,
    organizationId,
    { decision, approval_notes: notes }
  );
}

export function executeSafeScanApi(
  accessToken: string,
  scanId: string,
  organizationId?: string | null
) {
  return apiJsonRequest<ScanJobRecord>(
    `${getApiV1Url()}/assessment/scans/${scanId}/execute`,
    "POST",
    accessToken,
    organizationId
  );
}

export function importNmapXmlApi(
  accessToken: string,
  payload: { asset_id?: string | null; raw_content: string; target_label?: string },
  organizationId?: string | null
) {
  return apiJsonRequest<{
    scan_job: ScanJobRecord;
    findings_imported: number;
    findings: VulnerabilityDetailRecord[];
  }>(
    `${getApiV1Url()}/assessment/import/nmap`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function importZapJsonApi(
  accessToken: string,
  payload: { asset_id?: string | null; raw_content: string; target_label?: string },
  organizationId?: string | null
) {
  return apiJsonRequest<{
    scan_job: ScanJobRecord;
    findings_imported: number;
    findings: VulnerabilityDetailRecord[];
  }>(
    `${getApiV1Url()}/assessment/import/zap`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export function fetchAssessmentVulnerabilitiesApi(
  accessToken: string,
  organizationId?: string | null,
  datasetMode: "live" | "demo" = "live"
) {
  return apiJsonRequest<VulnerabilityDetailRecord[]>(
    `${getApiV1Url()}/assessment/vulnerabilities?dataset_mode=${datasetMode}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function updateVulnerabilityApi(
  accessToken: string,
  vulnId: string,
  payload: {
    status: "open" | "patching" | "mitigated" | "accepted_risk";
    remediation?: string;
  },
  organizationId?: string | null
) {
  return apiJsonRequest<VulnerabilityDetailRecord>(
    `${getApiV1Url()}/assessment/vulnerabilities/${vulnId}`,
    "PATCH",
    accessToken,
    organizationId,
    payload
  );
}

export function generateVulnerabilityPdfApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<VulnerabilityPdfReportRecord>(
    `${getApiV1Url()}/assessment/reports/pdf`,
    "POST",
    accessToken,
    organizationId
  );
}

// ==============================================================================
// Phase 10: AI Cybersecurity Assistant, n8n Automation & Report Center
// ==============================================================================

export interface AiStatusRecord {
  provider: "gemini" | "rule_based";
  gemini_configured: boolean;
  model_name: string;
  fallback_mode: boolean;
  redaction_enabled: boolean;
  prompt_injection_guard: boolean;
  autonomous_execution_disabled: boolean;
  capabilities: string[];
}

export interface AiMessageRecord {
  id: string;
  organization_id: string;
  user_id: string | null;
  role: "user" | "assistant";
  content: string;
  provider: "gemini" | "rule_based";
  model_name: string | null;
  redactions_applied: number;
  prompt_injection_flagged: boolean;
  context_summary: Record<string, unknown>;
  is_synthetic: boolean;
  created_at: string;
}

export function fetchAiStatusApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<AiStatusRecord>(
    `${getApiV1Url()}/ai/status`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchAiMessagesApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<AiMessageRecord[]>(
    `${getApiV1Url()}/ai/messages`,
    "GET",
    accessToken,
    organizationId
  );
}

export function sendAiChatApi(
  accessToken: string,
  payload: {
    message: string;
    include_org_context?: boolean;
    dataset_mode?: "live" | "demo";
  },
  organizationId?: string | null
) {
  return apiJsonRequest<{
    user_message: AiMessageRecord;
    assistant_message: AiMessageRecord;
    disclaimer: string;
  }>(`${getApiV1Url()}/ai/chat`, "POST", accessToken, organizationId, payload);
}

export function clearAiMessagesApi(accessToken: string, organizationId?: string | null) {
  return apiJsonRequest<{ deleted: number }>(
    `${getApiV1Url()}/ai/messages`,
    "DELETE",
    accessToken,
    organizationId
  );
}

export interface AutomationChannelStatusRecord {
  n8n_webhook_configured: boolean;
  webhook_secret_configured: boolean;
  smtp_configured: boolean;
  whatsapp_configured: boolean;
  in_app_enabled: boolean;
}

export interface WorkflowTemplateRecord {
  template_id: string;
  filename: string;
  name: string;
  trigger_event: string;
  channels: string[];
  description: string;
  workflow_json: Record<string, unknown>;
}

export interface AutomationWorkflowRecord {
  id: string;
  organization_id: string;
  name: string;
  n8n_workflow_id: string | null;
  trigger_event: string;
  is_enabled: boolean;
  config: Record<string, unknown>;
  last_run_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AutomationExecutionRecord {
  id: string;
  organization_id: string;
  workflow_id: string | null;
  workflow_name: string;
  event_type: string;
  idempotency_key: string;
  channel: string;
  status: string;
  signature_verified: boolean;
  retry_count: number;
  http_status: number | null;
  payload_summary: Record<string, unknown>;
  error_message: string | null;
  is_synthetic: boolean;
  delivered_at: string | null;
  created_at: string;
}

export function fetchAutomationChannelStatusApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<AutomationChannelStatusRecord>(
    `${getApiV1Url()}/automation/channels/status`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchWorkflowTemplatesApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<WorkflowTemplateRecord[]>(
    `${getApiV1Url()}/automation/templates`,
    "GET",
    accessToken,
    organizationId
  );
}

export function fetchAutomationWorkflowsApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<AutomationWorkflowRecord[]>(
    `${getApiV1Url()}/automation/workflows`,
    "GET",
    accessToken,
    organizationId
  );
}

export function toggleAutomationWorkflowApi(
  accessToken: string,
  workflowId: string,
  isEnabled: boolean,
  organizationId?: string | null
) {
  return apiJsonRequest<AutomationWorkflowRecord>(
    `${getApiV1Url()}/automation/workflows/${workflowId}`,
    "PATCH",
    accessToken,
    organizationId,
    { is_enabled: isEnabled }
  );
}

export function fetchAutomationExecutionsApi(
  accessToken: string,
  organizationId?: string | null
) {
  return apiJsonRequest<AutomationExecutionRecord[]>(
    `${getApiV1Url()}/automation/executions`,
    "GET",
    accessToken,
    organizationId
  );
}

export function triggerAutomationWorkflowApi(
  accessToken: string,
  payload: {
    event_type:
      | "critical_alert"
      | "high_risk_incident"
      | "daily_summary"
      | "weekly_report"
      | "evidence_mismatch"
      | "whatsapp_alert";
    title: string;
    summary: string;
    severity?: "info" | "low" | "medium" | "high" | "critical";
    channels?: Array<"n8n_webhook" | "smtp" | "whatsapp" | "in_app">;
    idempotency_key?: string;
    dataset_mode?: "live" | "demo";
  },
  organizationId?: string | null
) {
  return apiJsonRequest<AutomationExecutionRecord[]>(
    `${getApiV1Url()}/automation/trigger`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

export type Phase10ReportType =
  | "daily_security"
  | "weekly_security"
  | "incident_response"
  | "forensic_investigation"
  | "vulnerability_assessment"
  | "ml_evaluation"
  | "executive_posture";

export interface ReportCenterRecord {
  id: string;
  organization_id: string;
  report_code: string | null;
  title: string;
  report_type: string;
  format: "pdf" | "csv";
  status: string;
  is_synthetic: boolean;
  storage_bucket: string;
  storage_path: string;
  generated_by: string | null;
  summary_json: Record<string, unknown>;
  signed_url: string | null;
  expires_in_seconds: number | null;
  created_at: string;
}

export function fetchReportsApi(
  accessToken: string,
  organizationId?: string | null,
  filters?: { reportType?: string; format?: string; datasetMode?: string }
) {
  const qs = new URLSearchParams();
  if (filters?.reportType && filters.reportType !== "all")
    qs.set("report_type", filters.reportType);
  if (filters?.format && filters.format !== "all") qs.set("format", filters.format);
  if (filters?.datasetMode && filters.datasetMode !== "all")
    qs.set("dataset_mode", filters.datasetMode);
  const query = qs.toString() ? `?${qs.toString()}` : "";
  return apiJsonRequest<ReportCenterRecord[]>(
    `${getApiV1Url()}/reports${query}`,
    "GET",
    accessToken,
    organizationId
  );
}

export function generateReportApi(
  accessToken: string,
  payload: {
    report_type: Phase10ReportType;
    format: "pdf" | "csv";
    title?: string;
    dataset_mode?: "live" | "demo";
  },
  organizationId?: string | null
) {
  return apiJsonRequest<ReportCenterRecord>(
    `${getApiV1Url()}/reports/generate`,
    "POST",
    accessToken,
    organizationId,
    payload
  );
}

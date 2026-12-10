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

/**
 * Returns the backend root URL without trailing `/api/v1`.
 */
export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured && configured.length > 0) {
    return configured.replace(/\/+$/, "").replace(/\/api\/v1$/, "");
  }
  return "http://localhost:8000";
}

/**
 * Returns the full `/api/v1` base URL regardless of whether
 * `NEXT_PUBLIC_API_URL` includes `/api/v1`.
 */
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
      headers: {
        Accept: "application/json",
      },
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
    return {
      ok: true,
      latencyMs,
      endpointUrl,
      checkedAt,
      data,
    };
  } catch (err) {
    const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));
    const message =
      err instanceof Error ? err.message : "Unable to reach FastAPI backend";
    return {
      ok: false,
      latencyMs,
      endpointUrl,
      checkedAt,
      error: message,
    };
  }
}

function buildAuthHeaders(
  accessToken: string,
  organizationId?: string | null
): HeadersInit {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
    Authorization: `Bearer ${accessToken}`,
  };
  if (organizationId) {
    headers["X-Organization-Id"] = organizationId;
  }
  return headers;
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
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
      return { ok: false, error: errBody.detail ?? `HTTP ${res.status}` };
    }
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
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
      return { ok: false, error: errBody.detail ?? `HTTP ${res.status}` };
    }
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
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
      return { ok: false, error: errBody.detail ?? `HTTP ${res.status}` };
    }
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
    if (!res.ok) {
      const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
      return { ok: false, error: errBody.detail ?? `HTTP ${res.status}` };
    }
    return { ok: true, data: (await res.json()) as SignedUrlPayload };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Backend request failed",
    };
  }
}

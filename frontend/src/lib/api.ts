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

export function getApiBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (configured && configured.length > 0) {
    return configured.replace(/\/+$/, "");
  }
  return "http://localhost:8000";
}

export async function probeBackendHealth(): Promise<HealthProbeResult> {
  const endpointUrl = `${getApiBaseUrl()}/api/v1/health`;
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

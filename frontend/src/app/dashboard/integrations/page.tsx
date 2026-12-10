import { SystemHealthConsole } from "@/components/system-health-console";

export default function IntegrationsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">
          Integrations & Live Backend Health
        </h2>
        <p className="text-muted-foreground text-xs">
          Real-time FastAPI `/api/v1/health` probe paired with Phase 3–4 security sensor
          integration readiness.
        </p>
      </div>

      <SystemHealthConsole />
    </div>
  );
}

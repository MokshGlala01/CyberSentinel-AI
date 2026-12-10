"use client";

import { useState } from "react";
import { BrainCircuit } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

const FEATURE_WEIGHTS = [
  { feature: "bytes_out_zscore", importance: 0.38 },
  { feature: "failed_ssh_rate", importance: 0.29 },
  { feature: "new_parent_proc", importance: 0.18 },
  { feature: "off_hours_login", importance: 0.15 },
];

export default function AiDetectionPage() {
  const [threshold, setThreshold] = useState(0.75);

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h2 className="font-heading text-xl font-bold">
            AI Anomaly Detection (Scikit-learn)
          </h2>
          <p className="text-muted-foreground text-xs">
            IsolationForest baseline scoring diagnostics (Phase 1 `ml/` scaffold; live
            inference connects in Phase 3).
          </p>
        </div>
        <Badge variant="purple" className="w-fit font-mono">
          Model: IsolationForest · Threshold {threshold.toFixed(2)}
        </Badge>
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <BrainCircuit className="size-4 text-[#00D9FF]" />
              Feature Attribution Weights (Demo)
            </CardTitle>
            <CardDescription>
              Relative contribution of Pandas telemetry features to anomaly scores
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={FEATURE_WEIGHTS} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis type="number" stroke="var(--muted-foreground)" fontSize={11} />
                <YAxis
                  type="category"
                  dataKey="feature"
                  width={130}
                  stroke="var(--muted-foreground)"
                  fontSize={11}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--card)",
                    borderColor: "var(--border)",
                    borderRadius: "8px",
                  }}
                />
                <Bar dataKey="importance" fill="#00D9FF" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="text-base">Sensitivity Calibration (Demo)</CardTitle>
            <CardDescription>
              Adjust anomaly threshold preview before Phase 3 deployment
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <div className="flex justify-between font-mono text-xs">
                <span>Decision Threshold</span>
                <span className="text-primary">{threshold.toFixed(2)}</span>
              </div>
              <input
                type="range"
                min="0.50"
                max="0.95"
                step="0.05"
                value={threshold}
                onChange={(e) => setThreshold(parseFloat(e.target.value))}
                aria-label="Anomaly detection threshold"
                className="w-full accent-[#00D9FF]"
              />
            </div>

            <div className="border-border bg-background/70 text-muted-foreground rounded-lg border p-3.5 font-mono text-xs">
              <p>
                Estimated Flagged Events:{" "}
                {threshold >= 0.85 ? "9" : threshold >= 0.7 ? "18" : "34"} / 24h (Demo)
              </p>
              <p className="mt-1">Pipeline: `ml/src/anomaly_detector.py`</p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

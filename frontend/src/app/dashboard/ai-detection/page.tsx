"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Cpu,
  Download,
  FileSpreadsheet,
  FlaskConical,
  Info,
  Play,
  RefreshCw,
  ShieldAlert,
  Upload,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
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
import {
  DEMO_ML_METRICS,
  DEMO_ML_MODELS,
  DEMO_ML_PREDICTIONS,
} from "@/data/phase8-demo-data";
import {
  fetchMlMetricsApi,
  fetchMlModelsApi,
  fetchMlPredictionsApi,
  runMlAnomalyApi,
  runMlPredictApi,
  uploadMlCsvBatchApi,
  type MLMetricsReportRecord,
  type MLModelInfoRecord,
  type MLPredictionRecord,
} from "@/lib/api";

function downloadSampleFlowCsv(samples: MLMetricsReportRecord["sample_flow_records"]) {
  const normal =
    samples.normal_sample ?? DEMO_ML_METRICS.sample_flow_records.normal_sample!;
  const attack =
    samples.attack_sample ?? DEMO_ML_METRICS.sample_flow_records.attack_sample!;
  const cols = Object.keys(normal);
  const lines = [
    cols.join(","),
    cols.map((c) => String(normal[c])).join(","),
    cols.map((c) => String(attack[c])).join(","),
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "unsw_nb15_compatible_sample.csv";
  a.click();
  URL.revokeObjectURL(url);
}

export default function AiDetectionPage() {
  const { accessToken, activeOrgId, activeRole, isDemoMode } = useAuth();
  const [models, setModels] = useState<MLModelInfoRecord[]>(DEMO_ML_MODELS);
  const [metricsReport, setMetricsReport] =
    useState<MLMetricsReportRecord>(DEMO_ML_METRICS);
  const [predictions, setPredictions] =
    useState<MLPredictionRecord[]>(DEMO_ML_PREDICTIONS);
  const [selectedMetricKey, setSelectedMetricKey] = useState<
    "random_forest" | "isolation_forest"
  >("random_forest");
  const [csvMode, setCsvMode] = useState<"classification" | "anomaly">("classification");
  const [selectedCsvFile, setSelectedCsvFile] = useState<File | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const canRunInference =
    isDemoMode || activeRole === "administrator" || activeRole === "soc_analyst";

  const loadAll = useCallback(async () => {
    if (isDemoMode || !accessToken || !activeOrgId) {
      setModels(DEMO_ML_MODELS);
      setMetricsReport(DEMO_ML_METRICS);
      setPredictions(DEMO_ML_PREDICTIONS);
      return;
    }

    const [modelsRes, metricsRes, predsRes] = await Promise.all([
      fetchMlModelsApi(accessToken, activeOrgId),
      fetchMlMetricsApi(accessToken, activeOrgId),
      fetchMlPredictionsApi(accessToken, activeOrgId, 50),
    ]);

    if (modelsRes.ok && modelsRes.data) setModels(modelsRes.data);
    if (metricsRes.ok && metricsRes.data) setMetricsReport(metricsRes.data);
    if (predsRes.ok && predsRes.data) setPredictions(predsRes.data);
  }, [accessToken, activeOrgId, isDemoMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadAll();
    });
    return () => cancelAnimationFrame(id);
  }, [loadAll]);

  const rfBlock = metricsReport.models.random_forest;
  const ifBlock = metricsReport.models.isolation_forest;
  const activeBlock = selectedMetricKey === "random_forest" ? rfBlock : ifBlock;

  const rocPlotData = (activeBlock?.metrics.roc_curve ?? []).map((pt) => ({
    ...pt,
    baseline: pt.fpr,
  }));
  const featureImportanceData = rfBlock?.metrics.feature_importance ?? [];
  const anomalyDistData = ifBlock?.metrics.anomaly_score_distribution ?? [];
  const cm = activeBlock?.metrics.confusion_matrix;

  const handleRunSampleFlows = async (mode: "classification" | "anomaly") => {
    const normal =
      metricsReport.sample_flow_records.normal_sample ??
      DEMO_ML_METRICS.sample_flow_records.normal_sample!;
    const attack =
      metricsReport.sample_flow_records.attack_sample ??
      DEMO_ML_METRICS.sample_flow_records.attack_sample!;

    if (isDemoMode || !accessToken) {
      toast.success(`Executed ${mode} preview on 2 UNSW-NB15 test flows (Demo Mode).`);
      return;
    }

    setBusyAction(`sample-${mode}`);
    const res =
      mode === "classification"
        ? await runMlPredictApi(
            accessToken,
            [normal, attack],
            ["sample-normal-udp", "sample-attack-ospf"],
            activeOrgId
          )
        : await runMlAnomalyApi(
            accessToken,
            [normal, attack],
            ["sample-normal-udp", "sample-attack-ospf"],
            activeOrgId
          );
    setBusyAction(null);

    if (!res.ok || !res.data) {
      toast.error(res.error ?? "ML inference failed");
      return;
    }
    toast.success(
      `${res.data.model_name} v${res.data.model_version}: scored ${res.data.total_records} flows (${res.data.flagged_count} flagged).`
    );
    await loadAll();
  };

  const handleUploadCsv = async () => {
    if (!selectedCsvFile) {
      toast.error("Choose a compatible UNSW-NB15 CSV file first.");
      return;
    }
    if (isDemoMode || !accessToken) {
      toast.success(`Validated CSV '${selectedCsvFile.name}' preview in Demo Mode.`);
      return;
    }

    setBusyAction("csv-upload");
    const res = await uploadMlCsvBatchApi(
      accessToken,
      selectedCsvFile,
      csvMode,
      activeOrgId
    );
    setBusyAction(null);

    if (!res.ok || !res.data) {
      toast.error(res.error ?? "CSV batch inference rejected");
      return;
    }
    toast.success(
      `Processed CSV (${res.data.total_records} flows, ${res.data.flagged_count} flagged).`
    );
    setSelectedCsvFile(null);
    await loadAll();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            AI Threat Detection &amp; Anomaly Scoring
          </h2>
          <p className="text-muted-foreground text-xs">
            Reproducible Scikit-learn Random Forest intrusion classification &amp;
            Isolation Forest anomaly detection trained strictly on UNSW-NB15.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {(isDemoMode || !accessToken) && (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO BENCHMARK PREVIEW
            </Badge>
          )}
          <Button size="xs" variant="outline" onClick={() => void loadAll()}>
            <RefreshCw className="size-3" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Advisory Guardrail Banner */}
      <div className="glass-panel flex items-start gap-2.5 rounded-xl border border-[#00D9FF]/25 bg-[#00D9FF]/5 p-3 text-xs">
        <Info className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
        <p className="text-muted-foreground">
          <strong>Statistical Triage Only:</strong> ML attack probabilities and Isolation
          Forest anomaly scores are separated from rule-based SIEM severities.
          Incompatible Wazuh or Snort alerts lacking the 34 UNSW-NB15 network-flow
          features are automatically recorded as{" "}
          <span className="text-foreground font-mono">Not Evaluated</span>—never coerced
          into the model or acted upon autonomously.
        </p>
      </div>

      {/* Artifacts missing notice if unbuilt */}
      {!metricsReport.artifacts_ready && metricsReport.notice && (
        <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-400" />
          <span>{metricsReport.notice}</span>
        </div>
      )}

      {/* Available Models Registry */}
      <div className="grid gap-4 lg:grid-cols-2">
        {models.map((m) => (
          <Card key={`${m.name}-${m.version}`} className="glass-panel">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BrainCircuit className="size-4 text-[#00D9FF]" />
                  <CardTitle className="text-sm">{m.name}</CardTitle>
                </div>
                <div className="flex items-center gap-1.5">
                  <Badge variant="outline" className="font-mono text-[10px]">
                    v{m.version}
                  </Badge>
                  <Badge
                    variant={m.artifact_available ? "success" : "destructive"}
                    className="font-mono text-[10px]"
                  >
                    {m.artifact_available ? "ARTIFACT READY" : "MISSING ARTIFACT"}
                  </Badge>
                </div>
              </div>
              <CardDescription className="text-xs">
                {m.algorithm} · {m.model_type.replace("_", " ")} · Dataset:{" "}
                <span className="text-foreground font-medium">{m.dataset_name}</span>
              </CardDescription>
            </CardHeader>
            <CardContent className="grid grid-cols-3 gap-2 font-mono text-[11px]">
              <div className="rounded border border-white/10 p-2">
                <span className="text-muted-foreground block text-[10px]">
                  Schema Features
                </span>
                <span className="font-semibold">{m.feature_count} columns</span>
              </div>
              <div className="rounded border border-white/10 p-2">
                <span className="text-muted-foreground block text-[10px]">
                  Joblib File
                </span>
                <span className="block truncate">{m.artifact_path}</span>
              </div>
              <div className="rounded border border-white/10 p-2">
                <span className="text-muted-foreground block text-[10px]">
                  Trained At
                </span>
                <span className="block truncate">
                  {m.trained_at ? new Date(m.trained_at).toLocaleDateString() : "Pending"}
                </span>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Model Selector + Held-out Evaluation KPIs */}
      <Card className="glass-panel">
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="text-base">
                Held-Out UNSW-NB15 Test Evaluation Metrics
              </CardTitle>
              <CardDescription className="text-xs">
                Measured strictly against {activeBlock?.metrics.test_samples ?? 0}{" "}
                held-out test flow records with zero preprocessing data leakage.
              </CardDescription>
            </div>
            <div className="flex items-center rounded-md border border-white/10 p-0.5 font-mono text-[11px]">
              <button
                type="button"
                onClick={() => setSelectedMetricKey("random_forest")}
                className={`rounded px-2.5 py-1 ${
                  selectedMetricKey === "random_forest"
                    ? "bg-[#00D9FF]/20 text-[#00D9FF]"
                    : "text-muted-foreground"
                }`}
              >
                Random Forest
              </button>
              <button
                type="button"
                onClick={() => setSelectedMetricKey("isolation_forest")}
                className={`rounded px-2.5 py-1 ${
                  selectedMetricKey === "isolation_forest"
                    ? "bg-indigo-500/20 text-indigo-300"
                    : "text-muted-foreground"
                }`}
              >
                Isolation Forest
              </button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!activeBlock ? (
            <div className="text-muted-foreground py-6 text-center text-xs">
              Evaluation metrics not available yet. Run training &amp; evaluation scripts
              in `ml/`.
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-7">
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">
                  Accuracy
                </div>
                <div className="font-heading mt-1 text-lg font-bold">
                  {(activeBlock.metrics.accuracy * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">
                  Precision
                </div>
                <div className="font-heading mt-1 text-lg font-bold">
                  {(activeBlock.metrics.precision * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">Recall</div>
                <div className="font-heading mt-1 text-lg font-bold text-emerald-400">
                  {(activeBlock.metrics.recall * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">
                  F1-Score
                </div>
                <div className="font-heading mt-1 text-lg font-bold text-[#00D9FF]">
                  {(activeBlock.metrics.f1_score * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">ROC-AUC</div>
                <div className="font-heading mt-1 text-lg font-bold text-indigo-400">
                  {activeBlock.metrics.roc_auc != null
                    ? activeBlock.metrics.roc_auc.toFixed(4)
                    : "N/A"}
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">
                  False Positive Rate
                </div>
                <div className="font-heading mt-1 text-lg font-bold text-amber-400">
                  {(activeBlock.metrics.false_positive_rate * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-lg border border-white/10 p-3">
                <div className="text-muted-foreground font-mono text-[10px]">
                  Train Duration
                </div>
                <div className="font-heading mt-1 text-lg font-bold">
                  {activeBlock.metrics.training_duration_seconds.toFixed(2)}s
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Confusion Matrix + ROC Curve */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-5">
          <CardHeader>
            <CardTitle className="text-base">
              Confusion Matrix ({activeBlock?.algorithm ?? "Model"})
            </CardTitle>
            <CardDescription className="text-xs">
              Actual vs. predicted classification counts on held-out UNSW-NB15 test flows.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {!cm ? (
              <div className="text-muted-foreground py-12 text-center text-xs">
                No confusion matrix available.
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-3 text-center font-mono">
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4">
                  <div className="text-muted-foreground text-[10px] uppercase">
                    True Negative (Normal)
                  </div>
                  <div className="mt-1 text-2xl font-bold text-emerald-400">
                    {cm.tn.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4">
                  <div className="text-muted-foreground text-[10px] uppercase">
                    False Positive (False Alarm)
                  </div>
                  <div className="mt-1 text-2xl font-bold text-amber-400">
                    {cm.fp.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4">
                  <div className="text-muted-foreground text-[10px] uppercase">
                    False Negative (Missed Attack)
                  </div>
                  <div className="mt-1 text-2xl font-bold text-red-400">
                    {cm.fn.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-lg border border-[#00D9FF]/30 bg-[#00D9FF]/10 p-4">
                  <div className="text-muted-foreground text-[10px] uppercase">
                    True Positive (Detected Attack)
                  </div>
                  <div className="mt-1 text-2xl font-bold text-[#00D9FF]">
                    {cm.tp.toLocaleString()}
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-7">
          <CardHeader>
            <CardTitle className="text-base">
              ROC Curve (AUC ={" "}
              {activeBlock?.metrics.roc_auc != null
                ? activeBlock.metrics.roc_auc.toFixed(4)
                : "N/A"}
              )
            </CardTitle>
            <CardDescription className="text-xs">
              True Positive Rate vs. False Positive Rate compared to random classifier
              baseline.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64 w-full">
            {rocPlotData.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                ROC curve not available.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={rocPlotData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis
                    dataKey="fpr"
                    type="number"
                    domain={[0, 1]}
                    tick={{ fontSize: 11, fill: "#94A3B8" }}
                    label={{
                      value: "False Positive Rate",
                      position: "insideBottom",
                      offset: -2,
                      fill: "#94A3B8",
                      fontSize: 10,
                    }}
                  />
                  <YAxis
                    type="number"
                    domain={[0, 1]}
                    tick={{ fontSize: 11, fill: "#94A3B8" }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0D1424",
                      borderColor: "rgba(148,163,184,0.2)",
                      borderRadius: "8px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="tpr"
                    name="Model TPR"
                    stroke="#00D9FF"
                    fill="#00D9FF"
                    fillOpacity={0.2}
                  />
                  <Line
                    type="linear"
                    dataKey="baseline"
                    name="Random Baseline"
                    stroke="#64748B"
                    strokeDasharray="4 4"
                    dot={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Feature Importance + Isolation Forest Anomaly Score Distribution */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">
              Top Feature Importance (Random Forest)
            </CardTitle>
            <CardDescription className="text-xs">
              Gini impurity reduction across selected UNSW-NB15 network-flow attributes.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-72 w-full">
            {featureImportanceData.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No feature importance data available.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={featureImportanceData.slice(0, 10)} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis type="number" tick={{ fontSize: 11, fill: "#94A3B8" }} />
                  <YAxis
                    type="category"
                    dataKey="feature"
                    width={90}
                    tick={{ fontSize: 11, fill: "#94A3B8" }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0D1424",
                      borderColor: "rgba(148,163,184,0.2)",
                      borderRadius: "8px",
                    }}
                  />
                  <Bar
                    dataKey="importance"
                    name="Importance"
                    fill="#00D9FF"
                    radius={[0, 6, 6, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel">
          <CardHeader>
            <CardTitle className="text-base">
              Anomaly Score Distribution (Isolation Forest)
            </CardTitle>
            <CardDescription className="text-xs">
              Normalized [0, 1] test-split scores comparing benign baseline traffic vs.
              true attack flows (Decision threshold:{" "}
              {ifBlock?.metrics.anomaly_score_threshold?.toFixed(2) ?? "0.47"}).
            </CardDescription>
          </CardHeader>
          <CardContent className="h-72 w-full">
            {anomalyDistData.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-xs">
                No anomaly score distribution available.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={anomalyDistData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                  <XAxis dataKey="bin_label" tick={{ fontSize: 10, fill: "#94A3B8" }} />
                  <YAxis tick={{ fontSize: 11, fill: "#94A3B8" }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0D1424",
                      borderColor: "rgba(148,163,184,0.2)",
                      borderRadius: "8px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "11px" }} />
                  <Bar
                    dataKey="normal_count"
                    name="Normal Flows"
                    fill="#22C55E"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="attack_count"
                    name="Attack Flows"
                    fill="#EF4444"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Compatible CSV Upload & Sample Inference + Model Limitations */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="glass-panel lg:col-span-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FileSpreadsheet className="size-4 text-[#00D9FF]" />
              Batch CSV Inference &amp; Sample Validation
            </CardTitle>
            <CardDescription className="text-xs">
              Upload a CSV matching the exact 34 UNSW-NB15 training features (up to 250
              flows) or run verified UNSW-NB15 test flows.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="xs"
                variant="outline"
                onClick={() => downloadSampleFlowCsv(metricsReport.sample_flow_records)}
              >
                <Download className="size-3" />
                Download Compatible Sample CSV
              </Button>
              {canRunInference && (
                <>
                  <Button
                    size="xs"
                    disabled={busyAction === "sample-classification"}
                    onClick={() => void handleRunSampleFlows("classification")}
                  >
                    <Play className="size-3" />
                    Test Random Forest (2 Flows)
                  </Button>
                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={busyAction === "sample-anomaly"}
                    onClick={() => void handleRunSampleFlows("anomaly")}
                  >
                    <Cpu className="size-3" />
                    Test Isolation Forest (2 Flows)
                  </Button>
                </>
              )}
            </div>

            {canRunInference && (
              <div className="space-y-2 rounded-lg border border-white/10 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11px]">
                    Upload Compatible Flow CSV
                  </span>
                  <select
                    aria-label="CSV inference model mode"
                    value={csvMode}
                    onChange={(e) =>
                      setCsvMode(
                        e.target.value === "anomaly" ? "anomaly" : "classification"
                      )
                    }
                    className="bg-background rounded border border-white/10 px-2 py-1 font-mono text-[11px]"
                  >
                    <option value="classification">Random Forest (Classification)</option>
                    <option value="anomaly">Isolation Forest (Anomaly Score)</option>
                  </select>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="file"
                    accept=".csv"
                    aria-label="Compatible UNSW-NB15 CSV file"
                    onChange={(e) => setSelectedCsvFile(e.target.files?.[0] ?? null)}
                    className="text-muted-foreground file:bg-secondary file:text-secondary-foreground flex-1 text-xs file:mr-3 file:rounded file:border-0 file:px-2.5 file:py-1 file:text-xs"
                  />
                  <Button
                    size="xs"
                    disabled={!selectedCsvFile || busyAction === "csv-upload"}
                    onClick={() => void handleUploadCsv()}
                  >
                    <Upload className="size-3" />
                    {busyAction === "csv-upload" ? "Scoring..." : "Score CSV"}
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="glass-panel lg:col-span-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlert className="size-4 text-amber-400" />
              Model Limitations &amp; Safety Guardrails
            </CardTitle>
            <CardDescription className="text-xs">
              Academic scope boundaries, feature requirements, and human oversight
              guarantees.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {(activeBlock?.limitations ?? DEMO_ML_MODELS[0].limitations).map((lim, i) => (
              <div
                key={i}
                className="flex items-start gap-2 rounded border border-white/10 p-2.5"
              >
                <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-[#00D9FF]" />
                <span className="text-muted-foreground">{lim}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Stored Predictions Table */}
      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="text-base">
            Recent ML Inference &amp; Compatibility Audit Log
          </CardTitle>
          <CardDescription className="text-xs">
            Stored in PostgreSQL `ml_predictions` with model version, timestamp, input
            reference, and explicit `Not Evaluated` state for incompatible Wazuh/Snort
            schemas.
          </CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="text-muted-foreground border-b border-white/10 font-mono text-[10px] uppercase">
                <th className="py-2 pr-3">Model &amp; Version</th>
                <th className="py-2 pr-3">Input Reference</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">ML Prediction</th>
                <th className="py-2 pr-3">ML Score / Prob</th>
                <th className="py-2 pr-3">Rule Severity (SIEM)</th>
                <th className="py-2">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5 font-mono text-[11px]">
              {predictions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="text-muted-foreground py-5 text-center">
                    No ML predictions stored yet. Run a compatible flow sample or upload a
                    UNSW-NB15 CSV above.
                  </td>
                </tr>
              ) : (
                predictions.map((p) => (
                  <tr key={p.id}>
                    <td className="py-2 pr-3">
                      <div className="font-semibold">
                        {p.model_name ?? "Schema Guard"}
                      </div>
                      <div className="text-muted-foreground text-[10px]">
                        v{p.model_version ?? "n/a"} · {p.prediction_type}
                      </div>
                    </td>
                    <td className="max-w-[180px] truncate py-2 pr-3">
                      {p.input_reference ?? p.event_id ?? "—"}
                    </td>
                    <td className="py-2 pr-3">
                      <Badge
                        variant={
                          p.evaluation_status === "evaluated" ? "success" : "warning"
                        }
                        className="font-mono text-[10px]"
                      >
                        {p.evaluation_status === "evaluated"
                          ? "EVALUATED"
                          : "NOT EVALUATED"}
                      </Badge>
                    </td>
                    <td className="py-2 pr-3">
                      {p.evaluation_status === "not_evaluated" ? (
                        <span className="text-muted-foreground text-[10px]">
                          {p.not_evaluated_reason ?? "Incompatible schema"}
                        </span>
                      ) : (
                        <Badge
                          variant={p.is_anomaly ? "destructive" : "secondary"}
                          className="font-mono text-[10px]"
                        >
                          {p.predicted_label ?? (p.is_anomaly ? "Flagged" : "Normal")}
                        </Badge>
                      )}
                    </td>
                    <td className="py-2 pr-3">
                      {p.evaluation_status === "not_evaluated" ? (
                        "—"
                      ) : p.attack_probability != null ? (
                        <span className="text-[#00D9FF]">
                          {(p.attack_probability * 100).toFixed(1)}% prob
                        </span>
                      ) : (
                        <span className="text-indigo-300">
                          {p.anomaly_score.toFixed(3)} anomaly
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3">
                      {p.rule_based_severity ? (
                        <SeverityBadge
                          severity={
                            p.rule_based_severity as
                              "info" | "low" | "medium" | "high" | "critical"
                          }
                        />
                      ) : (
                        <span className="text-muted-foreground">Flow only</span>
                      )}
                    </td>
                    <td className="text-muted-foreground py-2">
                      {new Date(p.predicted_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}

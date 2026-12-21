"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Bot,
  FlaskConical,
  Loader2,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth/auth-context";
import { SafeMarkdown } from "@/components/dashboard/safe-markdown";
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
import { DEMO_AI_MESSAGES, SUGGESTED_AI_PROMPTS } from "@/data/phase10-demo-data";
import {
  clearAiMessagesApi,
  fetchAiMessagesApi,
  fetchAiStatusApi,
  sendAiChatApi,
  type AiMessageRecord,
  type AiStatusRecord,
} from "@/lib/api";

function buildDemoReply(prompt: string): {
  content: string;
  redactions: number;
  injection: boolean;
} {
  const injection =
    /ignore\s+(all\s+)?previous\s+instructions|reveal\s+(your\s+)?api\s*key|execute\s+(shell|bash|powershell)/i.test(
      prompt
    );
  const redactionMatches =
    prompt.match(
      /(AIza[0-9A-Za-z_\-]{12,}|AQ\.[0-9A-Za-z_\-\.]{12,}|password\s*[:=]\s*\S+|api[_-]?key\s*[:=]\s*\S+)/gi
    ) || [];
  const low = prompt.toLowerCase();

  let body =
    "### SOC Defensive Triage Summary\n" +
    "- Review linked alerts, source IPs, and hostnames in **Security Events**.\n" +
    "- Enrich suspicious public indicators via **Threat Intelligence** (VirusTotal / AbuseIPDB / NVD).\n" +
    "- Map findings to **MITRE ATT&CK** tactics and verify endpoint posture.";

  if (low.includes("t1110") || low.includes("ssh")) {
    body =
      "### MITRE ATT&CK T1110.001 — Brute Force: Password Guessing\n" +
      "- **Defensive Steps:** Enforce SSH key-only authentication, deploy fail2ban / Wazuh active-response rules (with human approval), and review auth logs for lateral pivots.\n" +
      "- **Verification:** Confirm failed login bursts drop after rate limiting.";
  } else if (low.includes("cvss") || low.includes("cve") || low.includes("vulnerab")) {
    body =
      "### Vulnerability & CVSS Guidance\n" +
      "- **CVE-2024-6387 (CVSS 8.1 High):** OpenSSH signal-handler race condition (`regreSSHion`).\n" +
      "- **Remediation:** Upgrade OpenSSH packages, restrict port `22/tcp` to management subnets, and re-verify via **Active Scans**.";
  } else if (low.includes("csp") || low.includes("hsts") || low.includes("header")) {
    body =
      "### Security Header Remediation\n" +
      "- Set `Content-Security-Policy: default-src 'self'` to reduce XSS exposure.\n" +
      "- Enable `Strict-Transport-Security: max-age=31536000; includeSubDomains` and `X-Frame-Options: DENY`.";
  } else if (
    low.includes("forensic") ||
    low.includes("sha-256") ||
    low.includes("custody")
  ) {
    body =
      "### Digital Forensics & Integrity Guidance\n" +
      "- Recompute the artifact **SHA-256 digest** and compare with intake metadata.\n" +
      "- Confirm append-only **chain-of-custody** hash links remain unbroken.\n" +
      "- Never send raw evidence files to external AI services automatically.";
  } else if (low.includes("ml") || low.includes("forest") || low.includes("anomal")) {
    body =
      "### ML Threat Detection Explanation\n" +
      "- **Random Forest (Supervised):** Evaluates 34 UNSW-NB15 network-flow features to classify `Normal` vs `Suspicious`.\n" +
      "- **Isolation Forest (Unsupervised):** Produces a `[0, 1]` anomaly deviation score relative to normal baseline traffic.\n" +
      "- Raw Wazuh/Snort alert text missing flow features is intentionally marked `Not Evaluated`.";
  } else if (low.includes("playbook") || low.includes("contain")) {
    body =
      "### Defensive Playbook Recommendation\n" +
      "1. **Triage** scope across correlated alerts and registered assets.\n" +
      "2. **Preserve** hashed evidence inside the private Forensic Vault.\n" +
      "3. **Simulate Containment** first; require Administrator approval for any real action.";
  } else if (low.includes("incident") || low.includes("draft")) {
    body =
      "### Incident Summary Draft (Synthetic Demo)\n" +
      "- **Status:** Investigating — high-severity authentication and integrity signals linked.\n" +
      "- **Next Steps:** Assign SOC analyst, validate evidence hashes, and propose simulated containment.";
  }

  const notice = injection
    ? "\n\n**Security Notice:** Potential prompt-injection wording detected and treated strictly as untrusted data."
    : "";

  return {
    content:
      `> **Mode:** Rule-Based Demo Response (Synthetic Telemetry)\n\n${body}${notice}\n\n` +
      "*AI-generated defensive guidance. Verify recommendations against organization policy and human SOC review before taking any action.*",
    redactions: redactionMatches.length,
    injection,
  };
}

export default function AiAssistantPage() {
  const { accessToken, activeOrgId, isDemoMode } = useAuth();
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<AiMessageRecord[]>(DEMO_AI_MESSAGES);
  const [statusInfo, setStatusInfo] = useState<AiStatusRecord | null>(null);
  const [includeOrgContext, setIncludeOrgContext] = useState(true);
  const [sending, setSending] = useState(false);
  const [clearing, setClearing] = useState(false);
  const demoSeqRef = useRef(1);

  const liveMode = !isDemoMode && Boolean(accessToken && activeOrgId);

  const loadThread = useCallback(async () => {
    if (!liveMode || !accessToken || !activeOrgId) {
      setMessages(DEMO_AI_MESSAGES);
      setStatusInfo(null);
      return;
    }
    const [statusRes, msgRes] = await Promise.all([
      fetchAiStatusApi(accessToken, activeOrgId),
      fetchAiMessagesApi(accessToken, activeOrgId),
    ]);
    if (statusRes.ok && statusRes.data) setStatusInfo(statusRes.data);
    if (msgRes.ok && msgRes.data) {
      setMessages(msgRes.data.length > 0 ? msgRes.data : DEMO_AI_MESSAGES);
    }
  }, [accessToken, activeOrgId, liveMode]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      void loadThread();
    });
    return () => cancelAnimationFrame(id);
  }, [loadThread]);

  const sendPrompt = async (promptText: string) => {
    const trimmed = promptText.trim();
    if (!trimmed || sending) return;
    setSending(true);
    setInput("");

    if (!liveMode || !accessToken || !activeOrgId) {
      const demoReply = buildDemoReply(trimmed);
      const nowIso = new Date().toISOString();
      const seq = demoSeqRef.current++;
      const userMsg: AiMessageRecord = {
        id: `demo-u-${seq}`,
        organization_id: "demo-org",
        user_id: null,
        role: "user",
        content: trimmed,
        provider: "rule_based",
        model_name: null,
        redactions_applied: demoReply.redactions,
        prompt_injection_flagged: demoReply.injection,
        context_summary: {},
        is_synthetic: true,
        created_at: nowIso,
      };
      const asstMsg: AiMessageRecord = {
        id: `demo-a-${seq}`,
        organization_id: "demo-org",
        user_id: null,
        role: "assistant",
        content: demoReply.content,
        provider: "rule_based",
        model_name: "rule-based-soc-v1",
        redactions_applied: demoReply.redactions,
        prompt_injection_flagged: demoReply.injection,
        context_summary: {},
        is_synthetic: true,
        created_at: nowIso,
      };
      setMessages((prev) => [...prev, userMsg, asstMsg]);
      setSending(false);
      return;
    }

    const res = await sendAiChatApi(
      accessToken,
      {
        message: trimmed,
        include_org_context: includeOrgContext,
        dataset_mode: "live",
      },
      activeOrgId
    );
    setSending(false);
    if (!res.ok || !res.data) {
      toast.error(res.error ?? "AI assistant request failed");
      return;
    }
    setMessages((prev) => {
      const base = prev.length === 1 && prev[0].id === "demo-ai-1" ? [] : prev;
      return [...base, res.data!.user_message, res.data!.assistant_message];
    });
  };

  const handleClear = async () => {
    if (!liveMode || !accessToken || !activeOrgId) {
      setMessages(DEMO_AI_MESSAGES);
      toast.success("Conversation cleared (Demo Mode).");
      return;
    }
    setClearing(true);
    const res = await clearAiMessagesApi(accessToken, activeOrgId);
    setClearing(false);
    if (!res.ok) {
      toast.error(res.error ?? "Failed to clear conversation");
      return;
    }
    setMessages(DEMO_AI_MESSAGES);
    toast.success("Cleared conversation history.");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-heading text-xl font-bold">
            CyberSentinel AI Security Assistant
          </h2>
          <p className="text-muted-foreground text-xs">
            Server-side Gemini integration with automatic secret redaction,
            prompt-injection guardrails, and rule-based defensive fallback.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!liveMode ? (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              <FlaskConical className="size-3" />
              DEMO · RULE-BASED FALLBACK
            </Badge>
          ) : statusInfo?.gemini_configured ? (
            <Badge variant="success" className="gap-1 font-mono text-[10px]">
              <Sparkles className="size-3" />
              GEMINI READY ({statusInfo.model_name})
            </Badge>
          ) : (
            <Badge variant="warning" className="gap-1 font-mono text-[10px]">
              RULE-BASED FALLBACK
            </Badge>
          )}
          <Button
            size="xs"
            variant="outline"
            disabled={clearing}
            onClick={() => void handleClear()}
          >
            <Trash2 className="size-3" />
            Clear Conversation
          </Button>
        </div>
      </div>

      {/* Security Guardrails Notice */}
      <div className="glass-panel flex items-start gap-2.5 rounded-xl border border-cyan-500/25 bg-cyan-500/5 p-3 text-xs">
        <ShieldCheck className="mt-0.5 size-4 shrink-0 text-[#00D9FF]" />
        <p className="text-muted-foreground">
          <strong>AI Safety Boundary:</strong> API keys, passwords, tokens, and emails are
          redacted before external processing. Security logs and evidence text are treated
          strictly as <em>untrusted data</em>. The assistant cannot execute commands or
          modify infrastructure, and all AI outputs require human SOC verification.
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader className="flex flex-wrap items-center justify-between gap-2 sm:flex-row">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <Bot className="size-4 text-[#00D9FF]" />
              Investigation Copilot Thread
            </CardTitle>
            <CardDescription className="text-xs">
              Select a suggested SOC question or ask about alerts, incidents, CVSS, MITRE
              ATT&amp;CK, forensics, or ML predictions.
            </CardDescription>
          </div>
          <label className="flex cursor-pointer items-center gap-1.5 font-mono text-[11px]">
            <input
              type="checkbox"
              checked={includeOrgContext}
              onChange={(e) => setIncludeOrgContext(e.target.checked)}
              className="size-3.5 accent-[#00D9FF]"
            />
            Include Authorized Org Context
          </label>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {SUGGESTED_AI_PROMPTS.map((prompt) => (
              <Button
                key={prompt}
                size="xs"
                variant="outline"
                disabled={sending}
                onClick={() => void sendPrompt(prompt)}
                className="h-auto max-w-full py-1 text-left text-[11px] whitespace-normal"
              >
                <Sparkles className="size-3 text-[#6366F1]" />
                {prompt}
              </Button>
            ))}
          </div>

          <div className="border-border bg-background/70 max-h-[28rem] space-y-3 overflow-y-auto rounded-xl border p-4">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-lg p-3 text-xs leading-relaxed ${
                  msg.role === "assistant"
                    ? "text-foreground border border-[#00D9FF]/25 bg-[#00D9FF]/5"
                    : "border-border bg-secondary text-foreground ml-auto max-w-xl border"
                }`}
              >
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase opacity-70">
                    {msg.role === "assistant"
                      ? `CyberSentinel AI · ${msg.provider === "gemini" ? "Gemini" : "Rule-Based"}`
                      : "SOC Analyst"}
                  </span>
                  <div className="flex flex-wrap gap-1">
                    {msg.redactions_applied > 0 && (
                      <Badge variant="warning" className="font-mono text-[9px]">
                        {msg.redactions_applied} Redacted
                      </Badge>
                    )}
                    {msg.prompt_injection_flagged && (
                      <Badge
                        variant="destructive"
                        className="gap-0.5 font-mono text-[9px]"
                      >
                        <ShieldAlert className="size-2.5" />
                        Injection Guard
                      </Badge>
                    )}
                  </div>
                </div>
                {msg.role === "assistant" ? (
                  <SafeMarkdown content={msg.content} />
                ) : (
                  <p className="whitespace-pre-wrap">{msg.content}</p>
                )}
              </div>
            ))}
            {sending && (
              <div className="text-muted-foreground flex items-center gap-2 rounded-lg border border-white/10 p-3 text-xs">
                <Loader2 className="size-4 animate-spin text-[#00D9FF]" />
                Analyzing redacted context and generating defensive recommendations...
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void sendPrompt(input);
            }}
            className="flex gap-2"
          >
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={sending}
              placeholder="Ask about an alert, incident draft, CVE/CVSS, MITRE technique, forensic finding, or ML result..."
            />
            <Button type="submit" disabled={sending || !input.trim()}>
              {sending ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <Send className="size-4" />
              )}
              Send
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

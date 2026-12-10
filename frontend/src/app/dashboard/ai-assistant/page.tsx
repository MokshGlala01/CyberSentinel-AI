"use client";

import { useState } from "react";
import { Bot, Send, Sparkles } from "lucide-react";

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

interface ChatMessage {
  id: string;
  role: "assistant" | "user";
  content: string;
}

const SUGGESTED_PROMPTS = [
  "Summarize INC-2026-041 findings",
  "Explain MITRE T1110.001 mitigation",
  "Check ML anomaly triggers on db-replica-03",
];

export default function AiAssistantPage() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "m-1",
      role: "assistant",
      content:
        "CyberSentinel AI Copilot (Demo Mode). Ask about synthetic incidents, MITRE ATT&CK techniques, or forensic playbooks. Live LLM/RAG integration connects in Phase 3.",
    },
  ]);

  const sendPrompt = (promptText: string) => {
    const trimmed = promptText.trim();
    if (!trimmed) return;

    const reply = trimmed.toLowerCase().includes("inc-2026-041")
      ? "[Demo Summary] INC-2026-041 involves macro-spawned PowerShell on fin-ws-019 (T1059.001). Endpoint was isolated via Wazuh playbook PB-02 and memory dump EVD-401 was SHA-256 hashed."
      : trimmed.toLowerCase().includes("t1110")
        ? "[Demo Guidance] MITRE T1110.001 (Password Guessing): Enforce SSH key-only auth, fail2ban/Wazuh active-response IP blocking, and MFA on prod-auth-01."
        : "[Demo Copilot] Based on synthetic telemetry, db-replica-03 triggered ML score 0.89 due to an outbound TLS byte spike (48.2 MB). Recommend inspecting Snort flow records before closing.";

    setMessages((prev) => [
      ...prev,
      { id: `u-${prev.length}`, role: "user", content: trimmed },
      { id: `a-${prev.length}`, role: "assistant", content: reply },
    ]);
    setInput("");
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-heading text-xl font-bold">CyberSentinel AI Assistant</h2>
          <p className="text-muted-foreground text-xs">
            Interactive SOC copilot UI (Phase 2 scripted demo responses).
          </p>
        </div>
        <Badge variant="warning" className="font-mono text-[10px]">
          DEMO COPILOT
        </Badge>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Bot className="size-4 text-[#00D9FF]" />
            Investigation Thread
          </CardTitle>
          <CardDescription>Select a quick prompt or type a query below</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {SUGGESTED_PROMPTS.map((prompt) => (
              <Button
                key={prompt}
                size="xs"
                variant="outline"
                onClick={() => sendPrompt(prompt)}
              >
                <Sparkles className="size-3 text-[#6366F1]" />
                {prompt}
              </Button>
            ))}
          </div>

          <div className="border-border bg-background/70 max-h-80 space-y-3 overflow-y-auto rounded-xl border p-4">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-lg p-3 text-xs leading-relaxed ${
                  msg.role === "assistant"
                    ? "text-foreground border border-[#00D9FF]/25 bg-[#00D9FF]/10"
                    : "border-border bg-secondary text-foreground ml-auto max-w-lg border"
                }`}
              >
                <span className="mb-1 block font-mono text-[10px] uppercase opacity-70">
                  {msg.role === "assistant" ? "CyberSentinel AI" : "SOC Analyst"}
                </span>
                {msg.content}
              </div>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendPrompt(input);
            }}
            className="flex gap-2"
          >
            <Input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about an incident, MITRE ID, or forensic artifact..."
            />
            <Button type="submit">
              <Send className="size-4" />
              Send
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

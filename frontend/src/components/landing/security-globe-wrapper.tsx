"use client";

import { useSyncExternalStore } from "react";
import dynamic from "next/dynamic";
import { ShieldCheck } from "lucide-react";

const SecurityGlobeCanvas = dynamic(() => import("./security-globe"), {
  ssr: false,
  loading: () => <GlobeFallback label="Initializing 3D Threat Globe..." />,
});

function GlobeFallback({ label }: { label: string }) {
  return (
    <div className="relative flex h-full w-full flex-col items-center justify-center rounded-2xl border border-[#00D9FF]/25 bg-[#0D1424]/80 p-6 text-center">
      <div className="relative flex size-44 items-center justify-center rounded-full border border-[#00D9FF]/30">
        <div className="absolute inset-3 animate-spin rounded-full border border-dashed border-[#6366F1]/50 [animation-duration:18s]" />
        <div className="absolute inset-8 rounded-full border border-[#00D9FF]/40" />
        <ShieldCheck className="size-12 text-[#00D9FF]" />
      </div>
      <p className="text-muted-foreground mt-4 font-mono text-xs">{label}</p>
    </div>
  );
}

const emptySubscribe = () => () => {};

function checkWebGLAvailable(): boolean {
  if (typeof window === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    return Boolean(
      window.WebGLRenderingContext &&
      (canvas.getContext("webgl2") || canvas.getContext("webgl"))
    );
  } catch {
    return false;
  }
}

export function SecurityGlobeWidget() {
  const canRenderWebGL = useSyncExternalStore(
    emptySubscribe,
    checkWebGLAvailable,
    () => false
  );

  return (
    <div className="border-border/80 relative h-[300px] w-full overflow-hidden rounded-2xl border bg-[#070B14]/85 shadow-2xl sm:h-[340px]">
      {canRenderWebGL ? (
        <SecurityGlobeCanvas />
      ) : (
        <GlobeFallback label="2D Cyber Telemetry Radar (WebGL Fallback)" />
      )}
      <div className="pointer-events-none absolute inset-x-3 bottom-3 flex items-center justify-between rounded-lg border border-white/10 bg-[#070B14]/80 px-3 py-1.5 backdrop-blur-md">
        <span className="font-mono text-[11px] text-[#00D9FF]">
          GLOBAL SENSOR MESH · DEMO TELEMETRY
        </span>
        <span className="font-mono text-[11px] text-slate-400">Drag to rotate</span>
      </div>
    </div>
  );
}

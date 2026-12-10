import Link from "next/link";
import { cn } from "cn";

interface CyberSentinelLogoProps {
  className?: string;
  size?: number;
  showWordmark?: boolean;
  showTagline?: boolean;
  href?: string;
}

export function CyberSentinelLogo({
  className,
  size = 36,
  showWordmark = true,
  showTagline = false,
  href,
}: CyberSentinelLogoProps) {
  const content = (
    <span className={cn("inline-flex items-center gap-3 select-none", className)}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 48 48"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0 drop-shadow-[0_0_12px_rgba(0,217,255,0.35)]"
      >
        <defs>
          <linearGradient
            id="cs-shield-grad"
            x1="6"
            y1="4"
            x2="42"
            y2="44"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#00D9FF" />
            <stop offset="100%" stopColor="#6366F1" />
          </linearGradient>
          <linearGradient
            id="cs-shield-fill"
            x1="24"
            y1="5"
            x2="24"
            y2="43"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#00D9FF" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#6366F1" stopOpacity="0.08" />
          </linearGradient>
        </defs>

        {/* Outer hexagonal shield */}
        <path
          d="M24 3.5L40 10V22.5C40 32.8 33.1 40.7 24 44.5C14.9 40.7 8 32.8 8 22.5V10L24 3.5Z"
          fill="url(#cs-shield-fill)"
          stroke="url(#cs-shield-grad)"
          strokeWidth="2.2"
          strokeLinejoin="round"
        />

        {/* Inner defense perimeter */}
        <path
          d="M24 8.5L35.5 13.2V22.2C35.5 29.8 30.5 35.8 24 39C17.5 35.8 12.5 29.8 12.5 22.2V13.2L24 8.5Z"
          stroke="#00D9FF"
          strokeOpacity="0.4"
          strokeWidth="1.2"
          strokeDasharray="3 2"
        />

        {/* Circuit neural traces */}
        <path
          d="M24 14V20M24 28V34M16.5 22.5H20.5M27.5 22.5H31.5"
          stroke="url(#cs-shield-grad)"
          strokeWidth="1.8"
          strokeLinecap="round"
        />

        {/* Central sentinel core & optic node */}
        <circle cx="24" cy="22.5" r="5" fill="#070B14" stroke="#00D9FF" strokeWidth="2" />
        <circle cx="24" cy="22.5" r="2" fill="#00D9FF" />

        {/* Corner telemetry nodes */}
        <circle cx="24" cy="13.5" r="1.4" fill="#6366F1" />
        <circle cx="16.5" cy="22.5" r="1.4" fill="#00D9FF" />
        <circle cx="31.5" cy="22.5" r="1.4" fill="#00D9FF" />
      </svg>

      {showWordmark && (
        <span className="flex flex-col leading-none">
          <span className="font-heading text-foreground text-base font-bold tracking-tight sm:text-lg">
            Cyber<span className="text-[#00D9FF]">Sentinel</span>{" "}
            <span className="text-[#6366F1]">AI</span>
          </span>
          {showTagline && (
            <span className="text-muted-foreground mt-0.5 font-mono text-[10px] tracking-wider uppercase">
              Detect · Investigate · Respond · Protect
            </span>
          )}
        </span>
      )}
    </span>
  );

  if (href) {
    return (
      <Link href={href} className="focus-visible:outline-none">
        {content}
      </Link>
    );
  }

  return content;
}

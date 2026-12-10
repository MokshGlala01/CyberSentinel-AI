import { Badge } from "@/components/ui/badge";
import type { SeverityLevel } from "@/data/demo-soc-data";

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  switch (severity) {
    case "critical":
      return (
        <Badge variant="destructive" className="font-mono text-[10px] uppercase">
          Critical
        </Badge>
      );
    case "high":
      return (
        <Badge variant="warning" className="font-mono text-[10px] uppercase">
          High
        </Badge>
      );
    case "medium":
      return (
        <Badge variant="purple" className="font-mono text-[10px] uppercase">
          Medium
        </Badge>
      );
    case "low":
      return (
        <Badge variant="default" className="font-mono text-[10px] uppercase">
          Low
        </Badge>
      );
    default:
      return (
        <Badge variant="success" className="font-mono text-[10px] uppercase">
          Info
        </Badge>
      );
  }
}

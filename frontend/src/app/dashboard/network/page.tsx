"use client";

import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { NETWORK_TRAFFIC_DATA } from "@/data/demo-soc-data";

const TOP_FLOWS = [
  {
    src: "185.220.101.44",
    dst: "10.10.1.14:22",
    proto: "TCP/SSH",
    packets: "14,820",
    action: "Dropped (Snort)",
  },
  {
    src: "91.214.124.71",
    dst: "10.10.2.15:443",
    proto: "HTTPS",
    packets: "6,410",
    action: "Blocked (WAF)",
  },
  {
    src: "10.24.8.119",
    dst: "198.51.100.22:443",
    proto: "TLS 1.3",
    packets: "39,104",
    action: "ML Flagged",
  },
];

export default function NetworkPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-heading text-xl font-bold">Network Telemetry (Snort NIDS)</h2>
        <p className="text-muted-foreground text-xs">
          Packet throughput, egress anomalies, and perimeter drop metrics (Demo Mode).
        </p>
      </div>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle>Ingress / Egress Bandwidth & Blocked Packets</CardTitle>
          <CardDescription>Last 60 minutes synthetic perimeter flow</CardDescription>
        </CardHeader>
        <CardContent className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={NETWORK_TRAFFIC_DATA}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
              <XAxis dataKey="window" stroke="var(--muted-foreground)" fontSize={11} />
              <YAxis stroke="var(--muted-foreground)" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "var(--card)",
                  borderColor: "var(--border)",
                  borderRadius: "8px",
                }}
              />
              <Legend />
              <Area
                type="monotone"
                dataKey="ingressMbps"
                name="Ingress Mbps"
                stroke="#00D9FF"
                fill="#00D9FF"
                fillOpacity={0.18}
              />
              <Area
                type="monotone"
                dataKey="egressMbps"
                name="Egress Mbps"
                stroke="#6366F1"
                fill="#6366F1"
                fillOpacity={0.16}
              />
              <Area
                type="monotone"
                dataKey="blockedPps"
                name="Blocked pps"
                stroke="#EF4444"
                fill="#EF4444"
                fillOpacity={0.14}
              />
            </AreaChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>

      <Card className="glass-panel">
        <CardHeader>
          <CardTitle>Flagged Network Flows</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Source IP</TableHead>
                <TableHead>Destination</TableHead>
                <TableHead>Protocol</TableHead>
                <TableHead>Packets</TableHead>
                <TableHead>Disposition</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {TOP_FLOWS.map((flow) => (
                <TableRow key={flow.src}>
                  <TableCell className="text-primary font-mono text-xs">
                    {flow.src}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{flow.dst}</TableCell>
                  <TableCell className="font-mono text-xs">{flow.proto}</TableCell>
                  <TableCell className="font-mono text-xs">{flow.packets}</TableCell>
                  <TableCell>
                    <Badge variant="destructive">{flow.action}</Badge>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

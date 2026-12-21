import { Activity, ArrowDown, ArrowUp, Gauge } from "lucide-react";
import { StatCard } from "@/components/ui/StatCard";
import { useApp } from "@/context/AppContext";
import { formatBytes, formatRate } from "@/lib/format";
import { stateMeta } from "@/lib/labels";

export function StatsGrid() {
  const { status } = useApp();
  const active = stateMeta(status.state).active;
  const hasLatency = active && status.latencyMs > 0;

  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard
        label="Download"
        value={active ? formatRate(status.downloadBps) : "—"}
        hint={active ? `${formatBytes(status.totalDownload)} this session` : "Not connected"}
        icon={ArrowDown}
        tone={active ? "success" : "neutral"}
      />
      <StatCard
        label="Upload"
        value={active ? formatRate(status.uploadBps) : "—"}
        hint={active ? `${formatBytes(status.totalUpload)} this session` : "Not connected"}
        icon={ArrowUp}
        tone={active ? "primary" : "neutral"}
      />
      <StatCard
        label="Data transferred"
        value={active ? formatBytes(status.totalUpload + status.totalDownload) : "—"}
        hint={active ? "Combined tunnel traffic" : "No active session"}
        icon={Activity}
        tone="neutral"
      />
      <StatCard
        label="Latency"
        value={hasLatency ? `${status.latencyMs} ms` : "—"}
        hint={status.verified ? "Tunnel verified" : active ? "Measuring…" : "Not connected"}
        icon={Gauge}
        tone={hasLatency ? "success" : "neutral"}
      />
    </div>
  );
}

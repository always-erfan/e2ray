import type { DiagnosticsReport } from "@/lib/api";

export function DiagnosticsFacts({ diagnostics }: { diagnostics: DiagnosticsReport }) {
  const net = diagnostics.network;
  const privilege = diagnostics.privileged
    ? diagnostics.privilegeMethod || "Available"
    : diagnostics.privilegeMethod || "Unavailable";
  const facts: Array<[string, string]> = [
    ["Platform", `${diagnostics.os || "—"} · ${diagnostics.arch || "—"}`],
    ["Privilege", privilege],
    ["TUN device", diagnostics.tunSupported ? "Available" : "Unavailable"],
    ["Firewall", diagnostics.firewallBackend || "None detected"],
    ["DNS backend", diagnostics.dnsBackend || "None detected"],
    ["IPv6", diagnostics.ipv6Supported ? "Enabled on host" : "Disabled on host"],
    ["Default interface", net?.defaultInterface || "—"],
    ["Default gateway", net?.defaultGateway || "—"],
  ];

  return (
    <div className="space-y-3">
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {facts.map(([label, value]) => (
          <div key={label} className="min-w-0 rounded-lg border border-border bg-surface-2 px-3 py-2">
            <p className="text-[10px] font-medium uppercase tracking-wider text-faint">{label}</p>
            <p className="mt-0.5 truncate text-xs font-medium text-text" title={value}>
              {value}
            </p>
          </div>
        ))}
      </div>
      {net && (
        <p className="text-xs leading-relaxed text-muted">
          Host DNS: <span className="break-all font-mono text-text">{(net.dns ?? []).join(", ") || "—"}</span>
        </p>
      )}
    </div>
  );
}

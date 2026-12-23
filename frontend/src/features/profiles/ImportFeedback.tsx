import { Alert } from "@/components/ui/Alert";
import type { ImportResult } from "@/lib/api";
import { compact } from "@/lib/collections";
import { formatLabel } from "@/lib/labels";

export function ImportFeedback({ result }: { result: ImportResult }) {
  const imported = compact(result.profiles).length;
  const errors = result.errors ?? [];
  const warnings = result.warnings ?? [];

  return (
    <div className="space-y-3">
      {imported > 0 && (
        <Alert tone="success" title={`${imported} profile${imported === 1 ? "" : "s"} imported`}>
          {result.detected?.format ? `Detected format: ${formatLabel(result.detected.format)}.` : "Profiles are ready to use."}
        </Alert>
      )}
      {errors.length > 0 && (
        <Alert tone="danger" title={`${errors.length} entr${errors.length === 1 ? "y" : "ies"} could not be imported`}>
          <ul className="mt-1 space-y-1 text-xs">
            {errors.slice(0, 6).map((item, index) => (
              <li key={index}>
                {item.name ? `${item.name}: ` : `#${item.index + 1}: `}
                {item.message}
              </li>
            ))}
          </ul>
        </Alert>
      )}
      {warnings.length > 0 && (
        <Alert tone="warning" title="Warnings">
          <ul className="mt-1 space-y-1 text-xs">
            {warnings.slice(0, 6).map((warning, index) => (
              <li key={index}>{warning}</li>
            ))}
          </ul>
        </Alert>
      )}
    </div>
  );
}

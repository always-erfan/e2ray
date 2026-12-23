import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Spinner } from "@/components/ui/Spinner";

interface BootScreenProps {
  error?: string;
  onRetry?: () => void;
}

export function BootScreen({ error, onRetry }: BootScreenProps) {
  return (
    <div className="flex h-full items-center justify-center bg-bg p-6">
      <div className="w-full max-w-sm rounded-2xl border border-border bg-surface p-6 text-center shadow-xl">
        <div className="mx-auto flex w-fit items-center justify-center rounded-2xl bg-white p-3 shadow-sm ring-1 ring-border">
          <img src="/logo.png" alt="e2ray logo" className="size-24 object-contain" />
        </div>
        <h1 className="mt-3 font-display text-lg font-semibold">e2ray</h1>
        {error ? (
          <>
            <Alert tone="danger" title="Could not start" className="mt-4 text-left">
              {error}
            </Alert>
            {onRetry && (
              <Button variant="primary" className="mt-4 w-full" onClick={onRetry}>
                Try again
              </Button>
            )}
          </>
        ) : (
          <div className="mt-4 flex items-center justify-center gap-2 text-sm text-muted">
            <Spinner label="Loading application state" />
            <span>Loading secure workspace…</span>
          </div>
        )}
      </div>
    </div>
  );
}

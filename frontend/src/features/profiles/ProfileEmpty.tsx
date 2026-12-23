import { ShieldCheck, Upload } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";

interface ProfileEmptyProps {
  hasFilters: boolean;
  onImport: () => void;
  onReset: () => void;
}

export function ProfileEmpty({ hasFilters, onImport, onReset }: ProfileEmptyProps) {
  if (hasFilters) {
    return (
      <div className="rounded-xl border border-border bg-surface">
        <EmptyState
          icon={ShieldCheck}
          title="No profiles match these filters"
          description="Try a different search term, or clear the filters to see every profile."
        />
        <div className="-mt-8 flex justify-center pb-8">
          <Button variant="secondary" size="sm" onClick={onReset}>
            Clear filters
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-border bg-surface">
      <EmptyState
        icon={ShieldCheck}
        title="No profiles yet"
        description="Import a share link, subscription, or configuration file to create your first VPN profile."
        action={
          <Button variant="primary" icon={<Upload className="size-4" aria-hidden="true" />} onClick={onImport}>
            Import profile
          </Button>
        }
      />
    </div>
  );
}

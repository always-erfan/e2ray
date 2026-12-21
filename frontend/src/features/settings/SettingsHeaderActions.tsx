import { RotateCcw, Save } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";

interface SettingsHeaderActionsProps {
  dirty: boolean;
  saving: boolean;
  onReset: () => void;
  onSave: () => void;
}

export function SettingsHeaderActions({ dirty, saving, onReset, onSave }: SettingsHeaderActionsProps) {
  return (
    <>
      {dirty && <Badge tone="warning" dot>Unsaved changes</Badge>}
      <Button
        variant="ghost"
        size="sm"
        disabled={!dirty || saving}
        icon={<RotateCcw className="size-3.5" aria-hidden="true" />}
        onClick={onReset}
      >
        Reset
      </Button>
      <Button
        variant="primary"
        size="sm"
        loading={saving}
        disabled={!dirty}
        icon={<Save className="size-3.5" aria-hidden="true" />}
        onClick={onSave}
      >
        Save changes
      </Button>
    </>
  );
}

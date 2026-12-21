import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Field } from "@/components/ui/Field";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { NumberField } from "@/components/ui/NumberField";
import { Switch } from "@/components/ui/Switch";
import type { Subscription } from "@/lib/api";
import { useEditSubscription } from "./useEditSubscription";

interface EditSubscriptionDialogProps {
  subscription: Subscription;
  onClose: () => void;
}

export function EditSubscriptionDialog({ subscription, onClose }: EditSubscriptionDialogProps) {
  const form = useEditSubscription(subscription, onClose);

  return (
    <Modal
      open
      onClose={onClose}
      title="Subscription settings"
      description="Control how this feed refreshes. Profiles remain available offline."
      busy={form.busy}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={onClose} disabled={form.busy}>Cancel</Button>
          <Button variant="primary" size="sm" loading={form.busy} onClick={() => void form.submit()}>
            Save changes
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {form.error && <Alert tone="danger">{form.error}</Alert>}
        <Field label="Name" htmlFor="edit-subscription-name" required>
          <Input id="edit-subscription-name" value={form.name} onChange={(e) => form.setName(e.target.value)} maxLength={120} />
        </Field>
        <div className="flex items-start justify-between gap-4 rounded-lg border border-border bg-surface-2 p-3">
          <div>
            <p className="text-sm font-medium text-text">Automatic updates</p>
            <p className="mt-0.5 text-xs leading-relaxed text-muted">
              Refresh profiles on the schedule below when auto-update is enabled in Settings.
            </p>
          </div>
          <Switch checked={form.autoUpdate} onChange={form.setAutoUpdate} label="Toggle automatic updates" />
        </div>
        <Field label="Update interval" htmlFor="edit-subscription-interval" hint="15 minutes to 10,080 minutes (7 days).">
          <NumberField
            id="edit-subscription-interval"
            value={form.intervalMinutes}
            min={15}
            max={10080}
            step={15}
            suffix="minutes"
            onChange={form.setIntervalMinutes}
          />
        </Field>
      </div>
    </Modal>
  );
}

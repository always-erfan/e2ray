import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Checkbox } from "@/components/ui/Checkbox";
import { CredentialFieldInput } from "@/components/ui/CredentialFieldInput";
import { Modal } from "@/components/ui/Modal";
import { useNow } from "@/hooks/useNow";
import type { AuthChallenge } from "@/lib/api";
import { formatCountdown, formatRemaining } from "@/lib/format";
import { useAuthForm } from "./useAuthForm";

export function AuthForm({ challenge }: { challenge: AuthChallenge }) {
  const form = useAuthForm(challenge);
  const remaining = formatRemaining(challenge.expiresAt, useNow(1000));
  const expired = remaining <= 0;

  return (
    <Modal
      open
      onClose={() => void form.cancel()}
      title={challenge.title || "Authentication required"}
      description={challenge.message || undefined}
      size="md"
      busy={form.busy}
      footer={
        <>
          <span className="mr-auto text-xs text-muted">
            {expired ? "Request expired" : `Expires in ${formatCountdown(remaining)}`}
          </span>
          <Button variant="secondary" size="sm" disabled={form.busy} onClick={() => void form.cancel()}>
            Cancel
          </Button>
          <Button variant="primary" size="sm" loading={form.busy} disabled={expired} onClick={() => void form.submit()}>
            Continue
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {challenge.maxSteps > 1 && (
          <p className="text-xs text-muted">Step {challenge.step} of {challenge.maxSteps}</p>
        )}
        {expired && (
          <Alert tone="warning" title="This request expired">
            Cancel and start the connection again to receive a fresh request.
          </Alert>
        )}
        {form.error && <Alert tone="danger">{form.error}</Alert>}
        {(challenge.fields ?? []).map((field) => (
          <CredentialFieldInput
            key={field.key}
            field={field}
            value={form.values[field.key] ?? ""}
            onChange={(value) => form.setValue(field.key, value)}
            idPrefix="auth"
          />
        ))}
        {challenge.canRemember && (
          <Checkbox
            checked={form.remember}
            onChange={form.setRemember}
            label="Remember on this device"
            description="Stored in the encrypted credential vault."
          />
        )}
      </div>
    </Modal>
  );
}

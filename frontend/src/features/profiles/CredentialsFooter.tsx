import { Button } from "@/components/ui/Button";
import type { CredentialsFormState } from "./useCredentialsForm";

interface CredentialsFooterProps {
  profileHasCredentials: boolean;
  form: CredentialsFormState;
  onClose: () => void;
}

export function CredentialsFooter({ profileHasCredentials, form, onClose }: CredentialsFooterProps) {
  if (form.fields === null) {
    return (
      <Button variant="secondary" size="sm" onClick={onClose} disabled={form.busy}>
        Close
      </Button>
    );
  }

  return (
    <>
      {profileHasCredentials && !form.confirmRemove && (
        <Button
          variant="ghost"
          size="sm"
          className="mr-auto text-danger hover:bg-danger-soft hover:text-danger"
          disabled={form.busy}
          onClick={() => form.setConfirmRemove(true)}
        >
          Remove saved
        </Button>
      )}
      {form.confirmRemove && (
        <Button variant="secondary" size="sm" className="mr-auto" disabled={form.busy} onClick={() => form.setConfirmRemove(false)}>
          Keep credentials
        </Button>
      )}
      <Button variant="secondary" size="sm" onClick={onClose} disabled={form.busy}>
        Close
      </Button>
      {form.confirmRemove ? (
        <Button variant="danger" size="sm" loading={form.busy} onClick={() => void form.remove()}>
          Remove credentials
        </Button>
      ) : (
        form.hasFields && (
          <Button variant="primary" size="sm" loading={form.busy} onClick={() => void form.save()}>
            Save credentials
          </Button>
        )
      )}
    </>
  );
}

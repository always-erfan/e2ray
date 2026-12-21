import { Alert } from "@/components/ui/Alert";
import { Modal } from "@/components/ui/Modal";
import { Spinner } from "@/components/ui/Spinner";
import type { Profile } from "@/lib/api";
import { protocolLabel } from "@/lib/labels";
import { CredentialsBody } from "./CredentialsBody";
import { CredentialsFooter } from "./CredentialsFooter";
import { useCredentialsForm } from "./useCredentialsForm";

interface CredentialsFormProps {
  profile: Profile;
  onClose: () => void;
}

export function CredentialsForm({ profile, onClose }: CredentialsFormProps) {
  const form = useCredentialsForm(profile, onClose);

  return (
    <Modal
      open
      onClose={onClose}
      title="Profile credentials"
      description={`${profile.name} · ${protocolLabel(profile.protocol)}`}
      busy={form.busy}
      footer={<CredentialsFooter profileHasCredentials={profile.hasCredentials} form={form} onClose={onClose} />}
    >
      {form.fields === null && !form.loadError && (
        <Spinner className="py-8" label="Loading credential requirements" />
      )}
      {form.loadError && <Alert tone="danger">{form.loadError}</Alert>}
      {form.fields !== null && (
        <CredentialsBody
          fields={form.fields}
          values={form.values}
          remember={form.remember}
          error={form.error}
          loadError={form.loadError}
          hasCredentials={profile.hasCredentials}
          confirmRemove={form.confirmRemove}
          onValue={form.setValue}
          onRemember={form.setRemember}
        />
      )}
    </Modal>
  );
}

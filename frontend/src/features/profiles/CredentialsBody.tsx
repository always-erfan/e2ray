import { Alert } from "@/components/ui/Alert";
import { Checkbox } from "@/components/ui/Checkbox";
import { Spinner } from "@/components/ui/Spinner";
import type { CredentialField } from "@/lib/api";
import { CredentialFieldsEditor } from "./CredentialFieldsEditor";

interface CredentialsBodyProps {
  fields: CredentialField[] | null;
  values: Record<string, string>;
  remember: boolean;
  error: string;
  loadError: string;
  hasCredentials: boolean;
  confirmRemove: boolean;
  onValue: (key: string, value: string) => void;
  onRemember: (value: boolean) => void;
}

export function CredentialsBody(props: CredentialsBodyProps) {
  const { fields, values, remember, error, loadError, hasCredentials, confirmRemove } = props;

  if (loadError) return <Alert tone="danger">{loadError}</Alert>;
  if (fields === null) return <Spinner className="py-8" label="Loading credential requirements" />;

  return (
    <div className="space-y-4">
      {fields.length === 0 && (
        <Alert tone="primary" title="No missing credentials">
          This profile does not need new credentials to connect.
          {hasCredentials && " Remove saved credentials below, then reopen this dialog to enter new values."}
        </Alert>
      )}
      {fields.length > 0 && (
        <>
          {error && <Alert tone="danger">{error}</Alert>}
          <CredentialFieldsEditor fields={fields} values={values} onChange={props.onValue} />
          <Checkbox
            checked={remember}
            onChange={props.onRemember}
            label="Remember on this device"
            description="Stored in the encrypted vault. Leave a field blank to keep the saved value."
          />
        </>
      )}
      {confirmRemove && (
        <Alert tone="danger" title="Remove saved credentials?">
          The saved secrets for this profile will be deleted from the vault.
        </Alert>
      )}
    </div>
  );
}

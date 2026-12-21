import { CredentialFieldInput } from "@/components/ui/CredentialFieldInput";
import type { CredentialField } from "@/lib/api";

interface CredentialFieldsEditorProps {
  fields: CredentialField[];
  values: Record<string, string>;
  onChange: (key: string, value: string) => void;
  idPrefix?: string;
}

export function CredentialFieldsEditor({ fields, values, onChange, idPrefix = "profile-credential" }: CredentialFieldsEditorProps) {
  return (
    <div className="space-y-4">
      {fields.map((field) => (
        <CredentialFieldInput
          key={field.key}
          field={field}
          value={values[field.key] ?? ""}
          onChange={(value) => onChange(field.key, value)}
          idPrefix={idPrefix}
        />
      ))}
    </div>
  );
}

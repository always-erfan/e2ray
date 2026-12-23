import type { CredentialField } from "@/lib/api";
import { Field } from "./Field";
import { Input } from "./Input";
import { Select } from "./Select";
import { Textarea } from "./Textarea";

const MULTILINE_KINDS = new Set(["private-key", "certificate"]);

interface CredentialFieldInputProps {
  field: CredentialField;
  value: string;
  onChange: (value: string) => void;
  idPrefix?: string;
}

export function CredentialFieldInput({ field, value, onChange, idPrefix = "credential" }: CredentialFieldInputProps) {
  const id = `${idPrefix}-${field.key}`;
  const multiline = MULTILINE_KINDS.has(field.kind);
  const masked = !multiline && (field.secret || field.kind === "password");

  return (
    <Field label={field.label} htmlFor={id} required={field.required} hint={field.help || field.placeholder || undefined}>
      {field.kind === "select" ? (
        <Select id={id} value={value} onChange={(event) => onChange(event.target.value)}>
          {(field.options ?? []).map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </Select>
      ) : multiline ? (
        <Textarea
          id={id}
          rows={4}
          spellCheck={false}
          value={value}
          placeholder={field.placeholder || undefined}
          onChange={(event) => onChange(event.target.value)}
          className="font-mono text-xs"
        />
      ) : (
        <Input
          id={id}
          type={masked ? "password" : "text"}
          value={value}
          autoComplete="off"
          spellCheck={false}
          placeholder={field.placeholder || undefined}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </Field>
  );
}

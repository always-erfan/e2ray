import type { CredentialField } from "@/lib/api";

/** Seeds select fields with their first option and stores text as strings. */
export function initializeCredentialValues(fields: CredentialField[]): Record<string, string> {
  const values: Record<string, string> = {};
  for (const field of fields) {
    values[field.key] = field.kind === "select" ? (field.options?.[0] ?? "") : "";
  }
  return values;
}

export function validateRequiredFields(fields: CredentialField[], values: Record<string, string>): string | null {
  for (const field of fields) {
    if (!field.required) continue;
    const value = (values[field.key] ?? "").trim();
    if (!value) return `${field.label} is required`;
  }
  return null;
}

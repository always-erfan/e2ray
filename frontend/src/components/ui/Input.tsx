import type { InputHTMLAttributes } from "react";
import { cn } from "@/lib/cn";

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean;
}

export const inputClass =
  "h-9 w-full rounded-lg border border-border bg-surface-2 px-3 text-sm text-text placeholder:text-faint transition-colors duration-150 hover:border-border-strong focus:border-primary disabled:cursor-not-allowed disabled:opacity-50";

export function Input({ invalid = false, className, ...rest }: InputProps) {
  return <input aria-invalid={invalid || undefined} className={cn(inputClass, invalid && "border-danger", className)} {...rest} />;
}

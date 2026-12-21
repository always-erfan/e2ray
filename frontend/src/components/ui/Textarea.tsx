import type { TextareaHTMLAttributes } from "react";
import { cn } from "@/lib/cn";
import { inputClass } from "./Input";

interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  invalid?: boolean;
}

export function Textarea({ invalid = false, className, ...rest }: TextareaProps) {
  return (
    <textarea
      aria-invalid={invalid || undefined}
      className={cn(inputClass, "h-auto min-h-24 resize-y py-2 leading-relaxed", invalid && "border-danger", className)}
      {...rest}
    />
  );
}

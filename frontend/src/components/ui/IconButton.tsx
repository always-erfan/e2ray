import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cn } from "@/lib/cn";

interface IconButtonProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "aria-label" | "children"> {
  label: string;
  variant?: "ghost" | "secondary";
  size?: "sm" | "md";
  children: ReactNode;
}

const VARIANTS = {
  ghost: "text-muted hover:bg-surface-2 hover:text-text",
  secondary: "border border-border bg-surface-2 text-muted hover:border-border-strong hover:bg-surface-3 hover:text-text",
};

const SIZES = {
  sm: "size-8",
  md: "size-9",
};

export function IconButton({ label, variant = "ghost", size = "md", className, children, type = "button", ...rest }: IconButtonProps) {
  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      className={cn(
        "inline-flex shrink-0 items-center justify-center rounded-lg transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-50",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

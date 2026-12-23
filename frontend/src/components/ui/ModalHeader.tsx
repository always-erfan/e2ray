import { X } from "lucide-react";
import { IconButton } from "./IconButton";

interface ModalHeaderProps {
  title: string;
  description?: string;
  onClose: () => void;
  busy?: boolean;
}

export function ModalHeader({ title, description, onClose, busy }: ModalHeaderProps) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
      <div className="min-w-0">
        <h2 className="font-display text-base font-semibold text-text">{title}</h2>
        {description && <p className="mt-1 text-xs leading-relaxed text-muted">{description}</p>}
      </div>
      <IconButton label="Close dialog" size="sm" onClick={onClose} disabled={busy} className="-mr-1 -mt-1">
        <X className="size-4" aria-hidden="true" />
      </IconButton>
    </div>
  );
}

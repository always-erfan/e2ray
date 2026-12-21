export function SidebarBrand({ version }: { version: string }) {
  return (
    <div className="flex h-16 items-center gap-2.5 border-b border-border px-4">
      <span className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary text-on-primary shadow-sm">
        <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 3 5 6v5c0 4.4 2.9 8.3 7 10 4.1-1.7 7-5.6 7-10V6l-7-3Z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      </span>
      <span className="min-w-0">
        <span className="block font-display text-base font-semibold leading-5 tracking-tight">e2ray</span>
        <span className="block text-[11px] leading-4 text-faint">v{version || "1.0.0"}</span>
      </span>
    </div>
  );
}

export function SidebarBrand({ version }: { version: string }) {
  return (
    <div className="flex h-16 items-center gap-2.5 border-b border-border px-4">
      <img src="/logo-mark.png" alt="" className="size-10 shrink-0 object-contain" aria-hidden="true" />
      <span className="min-w-0">
        <span className="block font-display text-base font-semibold leading-5 tracking-tight">e2ray</span>
        <span className="block text-[11px] leading-4 text-faint">v{version || "1.0.0"}</span>
      </span>
    </div>
  );
}

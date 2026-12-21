import { Funnel, Star } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { IconButton } from "@/components/ui/IconButton";
import { Select } from "@/components/ui/Select";
import { cn } from "@/lib/cn";
import type { ProfileListFilter } from "./ProfileToolbar";

interface ProfileFilterControlsProps {
  filter: ProfileListFilter;
  groups: string[];
  count: number;
  onChange: (patch: Partial<ProfileListFilter>) => void;
  onReset: () => void;
}

export function ProfileFilterControls({ filter, groups, count, onChange, onReset }: ProfileFilterControlsProps) {
  const hasFilters = Boolean(filter.query || filter.group || filter.engine || filter.favoritesOnly);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select aria-label="Filter by group" value={filter.group} onChange={(e) => onChange({ group: e.target.value })} className="w-36!">
        <option value="">All groups</option>
        {groups.map((group) => (
          <option key={group} value={group}>{group}</option>
        ))}
      </Select>
      <Select aria-label="Filter by engine" value={filter.engine} onChange={(e) => onChange({ engine: e.target.value })} className="w-36!">
        <option value="">All engines</option>
        <option value="sing-box">sing-box</option>
        <option value="xray">Xray</option>
        <option value="openvpn">OpenVPN</option>
        <option value="openconnect">OpenConnect</option>
        <option value="ssh">SSH</option>
      </Select>
      <Select aria-label="Sort profiles" value={filter.sort} onChange={(e) => onChange({ sort: e.target.value })} className="w-40!">
        <option value="recent">Recently updated</option>
        <option value="name">Name A–Z</option>
        <option value="server">Server A–Z</option>
        <option value="created">Oldest first</option>
      </Select>
      <IconButton
        label="Show favorites only"
        variant="secondary"
        aria-pressed={filter.favoritesOnly}
        onClick={() => onChange({ favoritesOnly: !filter.favoritesOnly })}
        className={cn(filter.favoritesOnly && "border-warning/50 bg-warning-soft text-warning")}
      >
        <Star className={cn("size-4", filter.favoritesOnly && "fill-current")} aria-hidden="true" />
      </IconButton>
      {hasFilters && (
        <Button variant="ghost" size="sm" icon={<Funnel className="size-3.5" aria-hidden="true" />} onClick={onReset}>
          Clear filters
        </Button>
      )}
      <span className="ml-auto text-xs tabular-nums text-muted">
        {count} profile{count === 1 ? "" : "s"}
      </span>
    </div>
  );
}

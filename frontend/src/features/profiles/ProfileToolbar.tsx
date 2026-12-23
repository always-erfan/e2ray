import { Search, Upload } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { ProfileFilterControls } from "./ProfileFilterControls";

export interface ProfileListFilter {
  query: string;
  group: string;
  engine: string;
  favoritesOnly: boolean;
  sort: string;
}

interface ProfileToolbarProps {
  filter: ProfileListFilter;
  groups: string[];
  count: number;
  onChange: (patch: Partial<ProfileListFilter>) => void;
  onReset: () => void;
  onImport: () => void;
}

export function ProfileToolbar({ filter, groups, count, onChange, onReset, onImport }: ProfileToolbarProps) {
  return (
    <Card className="space-y-3 p-3.5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" aria-hidden="true" />
          <Input
            aria-label="Search profiles"
            placeholder="Search name, server or description…"
            value={filter.query}
            onChange={(event) => onChange({ query: event.target.value })}
            className="pl-8"
            spellCheck={false}
          />
        </div>
        <Button variant="primary" size="md" icon={<Upload className="size-4" aria-hidden="true" />} onClick={onImport}>
          Import
        </Button>
      </div>
      <ProfileFilterControls filter={filter} groups={groups} count={count} onChange={onChange} onReset={onReset} />
    </Card>
  );
}

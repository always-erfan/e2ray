import { Star } from "lucide-react";
import { IconButton } from "@/components/ui/IconButton";
import { cn } from "@/lib/cn";
import type { ProfileActionProps } from "./ProfileRowActionButtons";

export function FavoriteButton({ profile, busy, actions }: ProfileActionProps) {
  return (
    <IconButton
      label={profile.favorite ? "Remove from favorites" : "Add to favorites"}
      size="sm"
      disabled={busy}
      onClick={() => actions.toggleFavorite(profile)}
      className={profile.favorite ? "text-warning" : undefined}
    >
      <Star className={cn("size-4", profile.favorite && "fill-current")} aria-hidden="true" />
    </IconButton>
  );
}

import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import type { Profile } from "@/lib/api";
import { CredentialsDialog } from "./CredentialsDialog";
import { ImportDialog } from "./ImportDialog";
import { ProfileEditDialog } from "./ProfileEditDialog";

interface ProfilesDialogsProps {
  importOpen: boolean;
  onCloseImport: () => void;
  editing: Profile | null;
  onCloseEdit: () => void;
  credentialsFor: Profile | null;
  onCloseCredentials: () => void;
  deleting: Profile | null;
  deleteBusy: boolean;
  onConfirmDelete: () => void;
  onCloseDelete: () => void;
}

export function ProfilesDialogs(props: ProfilesDialogsProps) {
  return (
    <>
      <ImportDialog open={props.importOpen} onClose={props.onCloseImport} />
      <ProfileEditDialog profile={props.editing} onClose={props.onCloseEdit} />
      <CredentialsDialog profile={props.credentialsFor} onClose={props.onCloseCredentials} />
      <ConfirmDialog
        open={props.deleting !== null}
        title="Delete profile?"
        message={props.deleting ? `“${props.deleting.name}” and its saved credentials will be permanently removed.` : ""}
        confirmLabel="Delete profile"
        busy={props.deleteBusy}
        onConfirm={props.onConfirmDelete}
        onClose={props.onCloseDelete}
      />
    </>
  );
}

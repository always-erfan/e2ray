import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Checkbox } from "@/components/ui/Checkbox";
import { Field } from "@/components/ui/Field";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Textarea } from "@/components/ui/Textarea";
import type { Profile } from "@/lib/api";
import { useProfileEditForm } from "./useProfileEditForm";

interface ProfileEditFormProps {
  profile: Profile;
  onClose: () => void;
}

export function ProfileEditForm({ profile, onClose }: ProfileEditFormProps) {
  const form = useProfileEditForm(profile, onClose);

  return (
    <Modal
      open
      onClose={onClose}
      title="Edit profile"
      description="Rename and organize this profile without changing its configuration."
      busy={form.busy}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={onClose} disabled={form.busy}>Cancel</Button>
          <Button variant="primary" size="sm" loading={form.busy} onClick={() => void form.save()}>Save changes</Button>
        </>
      }
    >
      <div className="space-y-4">
        {form.error && <Alert tone="danger">{form.error}</Alert>}
        <Field label="Name" htmlFor="edit-profile-name" required>
          <Input id="edit-profile-name" value={form.name} onChange={(event) => form.setName(event.target.value)} maxLength={120} />
        </Field>
        <Field label="Description" htmlFor="edit-profile-description">
          <Textarea
            id="edit-profile-description"
            rows={2}
            value={form.description}
            onChange={(event) => form.setDescription(event.target.value)}
            placeholder="Optional note about this server or location"
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Group" htmlFor="edit-profile-group">
            <Input id="edit-profile-group" value={form.group} onChange={(event) => form.setGroup(event.target.value)} placeholder="e.g. Work" />
          </Field>
          <Field label="Tags" htmlFor="edit-profile-tags" hint="Comma separated">
            <Input id="edit-profile-tags" value={form.tags} onChange={(event) => form.setTags(event.target.value)} placeholder="fast, eu" />
          </Field>
        </div>
        <Checkbox
          checked={form.favorite}
          onChange={form.setFavorite}
          label="Favorite profile"
          description="Pinned to the top of lists and suggested first on the dashboard."
        />
      </div>
    </Modal>
  );
}

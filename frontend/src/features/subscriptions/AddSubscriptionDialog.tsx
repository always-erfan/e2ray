import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Field } from "@/components/ui/Field";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { useAddSubscription } from "./useAddSubscription";

export function AddSubscriptionDialog({ onClose }: { onClose: () => void }) {
  const form = useAddSubscription(onClose);

  return (
    <Modal
      open
      onClose={onClose}
      title="Add subscription"
      description="e2ray downloads the feed, imports its profiles and stores the source for future updates."
      busy={form.busy}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={onClose} disabled={form.busy}>Cancel</Button>
          <Button variant="primary" size="sm" loading={form.busy} onClick={() => void form.submit()}>
            Download &amp; add
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {form.error && <Alert tone="danger">{form.error}</Alert>}
        <Field label="Name" htmlFor="subscription-name" hint="Optional — defaults to the URL host.">
          <Input
            id="subscription-name"
            value={form.name}
            onChange={(event) => form.setName(event.target.value)}
            placeholder="My subscription"
            maxLength={120}
          />
        </Field>
        <Field label="Subscription URL" htmlFor="subscription-url" required hint="HTTPS (or HTTP) link to a sing-box, Clash, Xray or share-link feed.">
          <Input
            id="subscription-url"
            type="url"
            value={form.url}
            onChange={(event) => form.setUrl(event.target.value)}
            placeholder="https://example.com/subscription"
            spellCheck={false}
          />
        </Field>
      </div>
    </Modal>
  );
}

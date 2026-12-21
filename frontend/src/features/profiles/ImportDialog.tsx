import { FolderOpen } from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { Button } from "@/components/ui/Button";
import { Field } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Textarea } from "@/components/ui/Textarea";
import { ImportFeedback } from "./ImportFeedback";
import { useImportForm } from "./useImportForm";

export function ImportDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const form = useImportForm(onClose);
  const busy = form.busy !== "";

  return (
    <Modal
      open={open}
      onClose={form.close}
      title="Import profiles"
      description="Paste configuration text or choose a file from disk."
      size="lg"
      busy={busy}
      footer={
        <>
          <Button
            variant="secondary"
            size="sm"
            loading={form.busy === "file"}
            disabled={busy}
            icon={<FolderOpen className="size-4" aria-hidden="true" />}
            onClick={() => void form.importFile()}
          >
            Choose file…
          </Button>
          <Button variant="ghost" size="sm" disabled={busy} onClick={form.close}>Close</Button>
          <Button
            variant="primary"
            size="sm"
            loading={form.busy === "text"}
            disabled={!form.text.trim() || busy}
            onClick={() => void form.importText()}
          >
            Import text
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Alert tone="primary">
          Supports VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and WireGuard share links; sing-box and Xray JSON;
          Clash YAML; OpenVPN and OpenConnect configs; SSH and Happ, Hiddify, NPV and NetMod bundles.
        </Alert>
        <Field label="Configuration text" htmlFor="import-text" hint="Credentials are stored in the encrypted vault, never in logs.">
          <Textarea
            id="import-text"
            rows={8}
            value={form.text}
            disabled={busy}
            spellCheck={false}
            placeholder="vless://… or server configuration…"
            onChange={(event) => form.setText(event.target.value)}
            className="font-mono text-xs"
          />
        </Field>
        {form.error && <Alert tone="danger">{form.error}</Alert>}
        {form.result && <ImportFeedback result={form.result} />}
      </div>
    </Modal>
  );
}

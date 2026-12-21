import { useCallback, useState } from "react";
import { useToast } from "@/context/ToastContext";
import { ProfileService, type ImportResult } from "@/lib/api";
import { compact } from "@/lib/collections";
import { errorMessage, isCancelError } from "@/lib/format";

export function useImportForm(onClose: () => void) {
  const toast = useToast();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState<"text" | "file" | "">("");
  const [result, setResult] = useState<ImportResult | null>(null);
  const [error, setError] = useState("");

  const close = useCallback(() => {
    if (busy) return;
    setText("");
    setResult(null);
    setError("");
    onClose();
  }, [busy, onClose]);

  const finish = (res: ImportResult) => {
    setResult(res);
    setError("");
    const imported = compact(res.profiles).length;
    if (imported > 0) {
      toast.success(`${imported} profile${imported === 1 ? "" : "s"} imported`);
      setText("");
    } else if ((res.errors ?? []).length > 0) {
      toast.error("Nothing was imported");
    }
  };

  const importText = async () => {
    if (!text.trim()) return setError("Paste a share link, subscription, or configuration first.");
    setBusy("text");
    setError("");
    try {
      finish(await ProfileService.ImportText(text));
    } catch (err) {
      const message = errorMessage(err, "Import failed");
      setError(message);
      toast.error(message);
    } finally {
      setBusy("");
    }
  };

  const importFile = async () => {
    setBusy("file");
    setError("");
    try {
      finish(await ProfileService.ImportFileDialog());
    } catch (err) {
      const message = errorMessage(err, "Import failed");
      if (!isCancelError(message)) {
        setError(message);
        toast.error(message);
      }
    } finally {
      setBusy("");
    }
  };

  return { text, setText, busy, result, error, importText, importFile, close };
}

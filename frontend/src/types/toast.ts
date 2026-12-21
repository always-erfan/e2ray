export type ToastTone = "success" | "error" | "info";

export interface ToastItemModel {
  id: number;
  tone: ToastTone;
  message: string;
}

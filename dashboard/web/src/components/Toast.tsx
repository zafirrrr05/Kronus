import { useApp } from "../store/app";

/** The single message area for action results. A polite live region, so screen readers
    announce it without interrupting. */
export function Toast() {
  const toast = useApp((s) => s.toast);
  return (
    <div className="toast" role="status" aria-live="polite" data-testid="toast">
      {toast?.text ?? ""}
    </div>
  );
}

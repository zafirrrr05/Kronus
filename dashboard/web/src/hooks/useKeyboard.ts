import { useEffect } from "react";
import { sendControl } from "../components/RunControls";
import { useApp } from "../store/app";

const TYPING = new Set(["INPUT", "SELECT", "TEXTAREA"]);

/** Space pause/resume, Right arrow step, P projector theme, H honeypot drawer, Escape close.
    Keys typed into inputs and selects are left alone, and when a button has focus, Space
    activates that button only. */
export function useKeyboard(): void {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (TYPING.has(target.tagName) || target.isContentEditable)) return;
      const app = useApp.getState();
      const state = app.run.runState;
      if (event.code === "Space") {
        if (target?.tagName === "BUTTON") return;
        event.preventDefault();
        // A run that has just been created may not have reported its state yet; it is
        // running, and the server holds the command until the run has started.
        const justStarted = state === null && app.run.runId !== null;
        if (state === "running" || justStarted) void sendControl({ action: "pause", value: null });
        else if (state === "paused") void sendControl({ action: "resume", value: null });
      } else if (event.key === "ArrowRight") {
        if (state === "paused") void sendControl({ action: "step", value: null });
      } else if (event.key === "p" || event.key === "P") {
        app.toggleProjector();
      } else if (event.key === "h" || event.key === "H") {
        if (app.run.started?.mode === "live") app.setDrawer(!app.drawerOpen);
      } else if (event.key === "Escape") {
        app.setDrawer(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

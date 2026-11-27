/* The app store: which screen is shown, the current run's state (fed by the stream),
   what is selected on Set up, and the small pieces of UI state. */
import { create } from "zustand";
import type { Mode, StreamMessage, StreamOrder } from "../contract";
import { api, ApiError } from "../api/client";
import { browserDeps, RunStream, type ConnectionStatus } from "../api/stream";
import { initialState, reduce } from "./reduce";
import type { RunViewState } from "./types";

export type Screen = "setup" | "bench" | "live" | "evidence";
export const SCREENS: Screen[] = ["setup", "bench", "live", "evidence"];
const RUN_KEY = "kronus.run";
const TOAST_MS = 6000;

export interface Selection {
  datasetId: string | null;
  profileId: string;
  mode: Mode;
  order: StreamOrder;
}

export interface Toast {
  id: number;
  text: string;
}

interface AppStore {
  screen: Screen;
  run: RunViewState;
  connection: ConnectionStatus | "none";
  selection: Selection;
  toast: Toast | null;
  drawerOpen: boolean;
  projector: boolean;
  pinned: string | null;
  /** Hash of a log entry shown as broken after "Tamper with a copy" (copy only). */
  brokenEntry: string | null;
  setScreen(screen: Screen): void;
  connect(runId: string): void;
  forget(): void;
  select(patch: Partial<Selection>): void;
  showToast(text: string): void;
  hideToast(id: number): void;
  setDrawer(open: boolean): void;
  toggleProjector(): void;
  pin(verdictId: string | null): void;
  markBroken(entryHash: string | null): void;
  applyBatch(messages: StreamMessage[]): void;
}

function screenFromUrl(): Screen {
  try {
    const value = new URLSearchParams(window.location.search).get("screen");
    return SCREENS.includes(value as Screen) ? (value as Screen) : "setup";
  } catch {
    return "setup";
  }
}

function writeScreen(screen: Screen): void {
  try {
    const url = new URL(window.location.href);
    url.searchParams.set("screen", screen);
    window.history.replaceState(null, "", url);
  } catch {
    // the URL is a convenience only
  }
}

function storeRun(runId: string | null): void {
  try {
    if (runId) window.sessionStorage.setItem(RUN_KEY, runId);
    else window.sessionStorage.removeItem(RUN_KEY);
  } catch {
    // storage may be blocked; reload restore is a convenience only
  }
}

export function storedRun(): string | null {
  try {
    return window.sessionStorage.getItem(RUN_KEY);
  } catch {
    return null;
  }
}

let stream: RunStream | null = null;
let toastCounter = 0;

export const useApp = create<AppStore>((set, get) => ({
  screen: screenFromUrl(),
  run: initialState(),
  connection: "none",
  selection: { datasetId: null, profileId: "registry", mode: "live", order: "scenario" },
  toast: null,
  drawerOpen: false,
  projector: false,
  pinned: null,
  brokenEntry: null,

  setScreen(screen) {
    writeScreen(screen);
    set({ screen });
  },

  connect(runId) {
    stream?.close();
    storeRun(runId);
    set({ run: initialState(), connection: "connecting", pinned: null, brokenEntry: null });
    const next = new RunStream(
      runId,
      (messages) => get().applyBatch(messages),
      (status) => {
        if (stream === next) set({ connection: status });
      },
      browserDeps,
      {
        exists: () => runExists(runId),
        onGone: () => {
          if (stream !== next) return;
          get().forget();
          get().setScreen("setup");
          get().showToast("The server no longer knows that run (it was probably restarted). Start a new run from Set up.");
        },
      },
    );
    stream = next;
    next.start(0);
  },

  forget() {
    stream?.close();
    stream = null;
    storeRun(null);
    set({ run: initialState(), connection: "none", pinned: null, brokenEntry: null, drawerOpen: false });
  },

  select(patch) {
    set({ selection: { ...get().selection, ...patch } });
  },

  showToast(text) {
    toastCounter += 1;
    const id = toastCounter;
    set({ toast: { id, text } });
    window.setTimeout(() => get().hideToast(id), TOAST_MS);
  },

  hideToast(id) {
    if (get().toast?.id === id) set({ toast: null });
  },

  setDrawer(open) {
    set({ drawerOpen: open });
  },

  toggleProjector() {
    const projector = !get().projector;
    if (projector) document.documentElement.dataset.theme = "projector";
    else delete document.documentElement.dataset.theme;
    set({ projector });
  },

  pin(verdictId) {
    set({ pinned: verdictId });
  },

  markBroken(entryHash) {
    set({ brokenEntry: entryHash });
  },

  applyBatch(messages) {
    const before = get().run;
    const after = messages.reduce(reduce, before);
    if (after !== before) set({ run: after });
  },
}));

/** True if the server knows the run, false on 404; rejects when the server cannot be reached. */
async function runExists(runId: string): Promise<boolean> {
  try {
    // An "after" past the end returns no events, only whether the run exists.
    await api.events(runId, 2 ** 31);
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return false;
    throw e;
  }
}

/** After a reload: reconnect the stored run if the server still knows it, else show Set up. */
export async function restoreRun(): Promise<void> {
  const runId = storedRun();
  if (!runId) return;
  let exists: boolean;
  try {
    exists = await runExists(runId);
  } catch {
    useApp.getState().showToast("The dashboard server is not answering. Start it with: python -m dashboard.server");
    return;
  }
  if (exists) useApp.getState().connect(runId);
  else {
    useApp.getState().forget();
    useApp.getState().setScreen("setup");
  }
}

/** True while the current run can still answer live actions. */
export function liveActionsAvailable(run: RunViewState): boolean {
  return run.started?.mode === "live" && run.runState !== null && !["stopped", "finished", "error"].includes(run.runState);
}

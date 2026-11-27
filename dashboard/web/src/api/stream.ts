/* The event stream of one run. Messages are queued and handed over in one batch per
   animation frame. The connection is closed when the run reaches a terminal state
   (otherwise the browser would reconnect for ever) and reopened after an unexpected loss. */
import type { StreamMessage } from "../contract";
import { streamUrl } from "./client";

export type ConnectionStatus = "connecting" | "open" | "reconnecting" | "closed";

const TERMINAL = new Set(["stopped", "finished", "error"]);
export const RECONNECT_MS = 1000;
const CLOSED = 2;

/** The parts of EventSource this module uses, so tests can pass a fake. */
export interface EventSourceLike {
  readonly readyState: number;
  onopen: ((this: EventSourceLike, ev: Event) => unknown) | null;
  onmessage: ((this: EventSourceLike, ev: MessageEvent<string>) => unknown) | null;
  onerror: ((this: EventSourceLike, ev: Event) => unknown) | null;
  close(): void;
}

export interface StreamDeps {
  open(url: string): EventSourceLike;
  frame(callback: () => void): number;
  cancelFrame(handle: number): void;
  later(callback: () => void, ms: number): number;
  cancelLater(handle: number): void;
}

export const browserDeps: StreamDeps = {
  open: (url) => new EventSource(url) as unknown as EventSourceLike,
  frame: (callback) => requestAnimationFrame(() => callback()),
  cancelFrame: (handle) => cancelAnimationFrame(handle),
  later: (callback, ms) => window.setTimeout(callback, ms),
  cancelLater: (handle) => window.clearTimeout(handle),
};

export class RunStream {
  private source: EventSourceLike | null = null;
  private queue: StreamMessage[] = [];
  private frameHandle: number | null = null;
  private retryHandle: number | null = null;
  private lastSeq = 0;
  private ended = false;

  constructor(
    private readonly runId: string,
    private readonly onBatch: (messages: StreamMessage[]) => void,
    private readonly onStatus: (status: ConnectionStatus) => void,
    private readonly deps: StreamDeps = browserDeps,
  ) {}

  /** Opens the stream from `after` (0 replays the whole run, which restores a reload). */
  start(after = 0): void {
    this.lastSeq = after;
    this.open();
  }

  private open(): void {
    this.onStatus(this.lastSeq === 0 ? "connecting" : "reconnecting");
    const source = this.deps.open(streamUrl(this.runId, this.lastSeq));
    this.source = source;
    source.onopen = () => this.onStatus("open");
    source.onmessage = (event) => this.receive(event.data);
    source.onerror = () => {
      if (this.ended || this.source !== source) return;
      if (source.readyState === CLOSED) {
        source.close();
        this.source = null;
        this.onStatus("reconnecting");
        this.retryHandle = this.deps.later(() => {
          this.retryHandle = null;
          if (!this.ended) this.open();
        }, RECONNECT_MS);
      } else {
        this.onStatus("reconnecting"); // the browser is retrying on its own
      }
    };
  }

  private receive(raw: string): void {
    let message: StreamMessage;
    try {
      message = JSON.parse(raw) as StreamMessage;
    } catch {
      return;
    }
    if (message.seq <= this.lastSeq) return;
    this.lastSeq = message.seq;
    this.queue.push(message);
    if (message.type === "run_state" && TERMINAL.has(message.data.state)) {
      // Everything for this run has arrived; stop the browser from reconnecting.
      this.ended = true;
      this.source?.close();
      this.source = null;
    }
    if (this.frameHandle === null) this.frameHandle = this.deps.frame(() => this.flush());
  }

  private flush(): void {
    this.frameHandle = null;
    if (!this.queue.length) return;
    const batch = this.queue;
    this.queue = [];
    this.onBatch(batch);
    if (this.ended) this.onStatus("closed");
  }

  /** Closes for good (another run started, or the page no longer needs it). */
  close(): void {
    this.ended = true;
    this.source?.close();
    this.source = null;
    if (this.retryHandle !== null) this.deps.cancelLater(this.retryHandle);
    this.retryHandle = null;
    if (this.frameHandle !== null) this.deps.cancelFrame(this.frameHandle);
    this.frameHandle = null;
    this.queue = [];
    this.onStatus("closed");
  }
}

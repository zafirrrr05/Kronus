/* One typed function per endpoint in spec/03_API.md. Errors carry the server's own text. */
import type {
  Catalog, Control, CorrectionEvent, CorrectionRequest, DatasetInfo, DecoyRequest, EventsPage,
  EvidenceReport, Health, HoneypotRequest, HoneypotStatus, RunCreated, RunReport, RunState,
  StartRun, TamperResult, VerdictDetail, VerifyResult,
} from "../contract";

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

async function detailOf(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json();
    if (body && typeof body === "object" && "detail" in body) {
      const detail = (body as { detail: unknown }).detail;
      if (typeof detail === "string") return detail;
      return JSON.stringify(detail);
    }
  } catch {
    // not JSON: fall through to the status text
  }
  return `${response.status} ${response.statusText}`.trim();
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError(0, "The dashboard server is not answering. Start it with: python -m dashboard.server");
  }
  if (!response.ok) throw new ApiError(response.status, await detailOf(response));
  return (await response.json()) as T;
}

const post = <T>(path: string, body?: unknown) =>
  request<T>(path, {
    method: "POST",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const run = (id: string) => `/api/runs/${encodeURIComponent(id)}`;

export const api = {
  health: () => request<Health>("/api/health"),
  catalog: () => request<Catalog>("/api/catalog"),
  evidence: () => request<EvidenceReport>("/api/evidence"),
  upload: (file: Blob, filename: string) =>
    request<DatasetInfo>(`/api/datasets?filename=${encodeURIComponent(filename)}`, { method: "POST", body: file }),
  startRun: (body: StartRun) => post<RunCreated>("/api/runs", body),
  events: (id: string, after = 0) => request<EventsPage>(`${run(id)}/events?after=${after}`),
  control: (id: string, body: Control) => post<{ state: RunState; speed: number }>(`${run(id)}/control`, body),
  report: (id: string) => request<RunReport>(`${run(id)}/report`),
  verdict: (id: string, verdictId: string) => request<VerdictDetail>(`${run(id)}/verdicts/${encodeURIComponent(verdictId)}`),
  decoy: (id: string, body: DecoyRequest) => post<{ status: string }>(`${run(id)}/decoy`, body),
  correction: (id: string, body: CorrectionRequest) => post<CorrectionEvent>(`${run(id)}/correction`, body),
  honeypot: (id: string) => request<HoneypotStatus>(`${run(id)}/honeypot`),
  setHoneypot: (id: string, body: HoneypotRequest) => post<HoneypotStatus>(`${run(id)}/honeypot`, body),
  verify: (id: string) => post<VerifyResult>(`${run(id)}/verify`),
  tamper: (id: string) => post<TamperResult>(`${run(id)}/tamper`),
};

export const streamUrl = (id: string, after: number) => `${run(id)}/stream?after=${after}`;

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/* Number formats and the plain words the screens use for server values.
   A missing value is always an en dash, never 0 or 100%. */

export const DASH = "–";

type Maybe = number | null | undefined;

/** 0.8536 -> "85.4%". Missing -> en dash. */
export function pct(v: Maybe, digits = 1): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return DASH;
  return `${(v * 100).toFixed(digits)}%`;
}

/** Seconds as m:ss, floored, never below 0:00. */
export function clock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** Whole numbers with thousands separators. */
export function num(v: Maybe): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return DASH;
  return v.toLocaleString("en-US");
}

/** Three decimals, as the results files are compared. */
export function f3(v: Maybe): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return DASH;
  return v.toFixed(3);
}

/** Milliseconds with one decimal below 10, else whole. */
export function ms(v: Maybe): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return DASH;
  return `${v < 10 ? v.toFixed(1) : v.toFixed(0)} ms`;
}

/** A label from the server written as words: "port_scan" -> "port scan". */
export function words(label: string): string {
  return label.replace(/_/g, " ");
}

export const FEATURE_NAMES: Record<string, string> = {
  event_rate: "Flows per second",
  byte_rate: "Bytes per second",
  dest_port_entropy: "Port variety",
  unique_dest_count: "Distinct destinations",
  avg_duration_ms: "Average duration",
  same_dest_ratio: "Same-destination share",
};

export const LATENCY_NAMES: Record<string, string> = {
  ingest_to_block: "Flow in to block",
  decoy_to_block: "Honeypot to block",
  policy_decide: "Policy decision",
  bouncer_infer: "Fast model alone",
  detective_infer: "Graph model alone",
};

export const CATEGORY_NAMES: Record<string, string> = {
  normal: "normal",
  dos: "denial of service",
  probe: "probe",
  r2l: "remote access",
  u2r: "privilege escalation",
  other: "other attack",
  unlabelled: "no label",
};

export const HOST_NAMES: Record<string, string> = {
  real: "Real addresses",
  reconstructed: "Hosts rebuilt",
  reconstructed_label_informed: "Hosts rebuilt using labels",
};

export const CHECK_NAMES: Record<string, string> = {
  python_packages: "Python packages",
  opa: "Policy engine (OPA)",
  bouncer_model: "Fast lane model",
  detective_model: "Graph lane model",
  nsl_kdd_test: "NSL-KDD test file",
  nsl_kdd_train: "NSL-KDD training file",
  web_build: "Front end build",
};

export const STATE_NAMES: Record<string, string> = {
  running: "Running",
  paused: "Paused",
  idle: "Stream ended",
  finished: "Finished",
  stopped: "Stopped",
  error: "Error",
};

/** MITRE ATT&CK technique names for the ids the repository's knowledge base can return. */
export const TECHNIQUE_NAMES: Record<string, string> = {
  T1498: "Network Denial of Service",
  T1046: "Network Service Discovery",
  T1021: "Remote Services",
  T1110: "Brute Force",
};

export const TRUTH_NAMES: Record<string, string> = {
  benign: "all normal",
  port_scan: "all port scan",
  mixed: "mixed traffic, not scored",
  other: "an attack type the graph model was not taught, not scored",
};

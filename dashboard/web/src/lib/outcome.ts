import type { Action } from "../contract";
import type { Outcome } from "../store/types";

/** What the policy did, in the five outcomes the screens show. */
export function outcomeOf(action: Action | string, reason: string | undefined): Outcome {
  if (action === "block") return "block";
  if (action === "throttled") return "throttled";
  if (action === "allowlist_exempt") return "exempt";
  if (action === "dry_run" && reason === "gray_zone") return "review";
  return "logged";
}

/** The word shown with each outcome colour (colour is never used alone). */
export const OUTCOME_WORDS: Record<Outcome, string> = {
  block: "Blocked",
  throttled: "Throttled",
  review: "Held for review",
  logged: "Logged only",
  exempt: "Exempt",
};

/** The CSS colour token of each outcome. */
export const OUTCOME_TOKENS: Record<Outcome, string> = {
  block: "--block",
  throttled: "--throttle",
  review: "--review",
  logged: "--logged",
  exempt: "--exempt",
};

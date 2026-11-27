/* FROZEN test helpers. Fixtures are recorded output of the real pipeline. */
import type { StreamMessage } from "../contract";
import benchRaw from "../fixtures/benchmark.ndjson?raw";
import liveRaw from "../fixtures/live.ndjson?raw";

const parse = (raw: string) => raw.trim().split("\n").map((l) => JSON.parse(l) as StreamMessage);
export const live = parse(liveRaw);
export const bench = parse(benchRaw);

export function ofType<K extends StreamMessage["type"]>(list: StreamMessage[], type: K) {
  return list.filter((m): m is Extract<StreamMessage, { type: K }> => m.type === type);
}

export function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.values(value).forEach(deepFreeze);
  }
  return value;
}

---
name: live-stage
description: Load before writing canvas drawing or animation code (stage, window graph, histograms).
---
# Canvas work
- Port `dashboard/design/src/` function by function; commit each drawing layer separately.
- Geometry and timing are pure functions in `geometry.ts`, tested; drawing only reads them.
- One rAF loop per canvas, started in an effect and cancelled in its cleanup (React StrictMode mounts twice: verify no double loop).
- Size with ResizeObserver and devicePixelRatio; `setTransform`, never cumulative `scale`.
- No per-frame React state updates, no store writes from the loop except the in-flight counts, which update only when they change.
- No randomness: jitter from the flow index. Time is the argument of `draw(now)`.
- Colours and fonts come from CSS variables, re-read when the theme changes.
- Check at 200 flows/s and after switching screens: particle list bounded, loop stopped when hidden screens do not need it.

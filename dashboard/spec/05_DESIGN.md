# Visual design

The design is finished. `dashboard/design/src/` is working code for it; the built
mockup shows the target. Port it faithfully, then connect it to real state. Do not
redesign, restyle or "improve" colours, type or layout.

| Mockup file | Port to |
|---|---|
| tokens.css | `styles/tokens.css`, verbatim |
| styles.css | `styles/app.css` |
| page.html | the React component structure |
| stage.js | `stage/geometry.ts` + `stage/stage.ts` |
| graph.js | `graph/layout.ts` + `graph/draw.ts` |
| hist.js | `bench/hist.ts` |
| app.js | reference for panel markup, wording and number formats **only** |

Where `app.js` or `stage.js` hard-code something (chapter sizes, a replay speed,
"900" seconds, a timeline, outcome counts drawn on canvas), `04_FRONTEND.md` says
what the real app does instead. `04_FRONTEND.md` wins.

## Identity
- One memorable thing: the stage, where the policy is the layout. Everything else
  is quiet, dense and aligned.
- Ground navy, flat panels separated by 1 px lines. No card shadows, gradients,
  glows (except the verdict token), glass effects or decorative animation.
- Type: Archivo Variable (use its width axis as the mockup does) and IBM Plex Mono
  for addresses and hashes only. Tabular numbers.
- Sentence case. No all-caps labels, no emoji, no eyebrow labels.

## Colour has one job each
Lane colours say **who** judged (fast, graph, decoy). Outcome colours say **what
the policy did** and always come with a word. Truth colours appear only in the
benchmark histograms. On the stage, squares are attack-labelled flows and circles
benign, so ground truth never depends on colour. Use tokens only; no raw hex in
components. Canvas code reads tokens from computed style and re-reads on theme
change.

## Motion
Motion shows data moving; nothing animates on page load, hover or screen change
beyond 150 ms state feedback. All motion derives from real messages. Jitter is a
hash of the flow index (no random numbers). Respect `prefers-reduced-motion`:
particles move without trails and the drawer does not slide.

## Canvas rules
Size by `devicePixelRatio`; redraw on resize via ResizeObserver; one
`requestAnimationFrame` loop per canvas, cancelled on unmount; no allocation-heavy
work per frame (reuse arrays, prune dead particles); aim for 60 fps with 400
particles. Time comes from the frame timestamp, passed into `draw(now)` so it can
be tested. Every canvas has `role="img"` and an `aria-label`, and the numbers it
shows are available as DOM text.

## Reading from the back of a room
Smallest text 12 px at 1366 wide and 14 px at 1920. The projector theme (P) is a
light, high-contrast version of the same layout.

# What we are building

KRONUS (the repository around this folder) detects network attacks with two
models, a honeypot, a policy engine and a hash-chained log. It has a JSON API but
no interface. We build a local web dashboard that lets a presenter **choose one
dataset and watch the whole system test it**, in a way a room of non-specialists
can follow and an examiner cannot catch out.

## Audience and setting

A college demonstration: one laptop, possibly a projector, no reliable internet.
The viewer sits metres away. The presenter talks while it runs.

## The five things on screen

| Screen | Question it answers | Key content |
|---|---|---|
| Set up | What am I testing, and is this machine ready? | datasets, upload, models, mode, machine checks, caveats |
| Benchmark | Do the published numbers reproduce? | scores landing on histograms, confusion matrix, parity badge |
| Live defense | What does the system do to each flow? | the stage, chapters, inspector, graph window, scores, breaker, blocks, log chain, latency |
| Honeypot (drawer) | What if someone attacks the decoy? | simulated attacker, real SSH session, resulting decision |
| Evidence | Where does it work and where does it fail? | all eight committed experiments, including the weak ones |

## The signature idea: the policy is the layout

On the Live screen a flow is a particle. The height at which it crosses the fast
lane ruler **is** its calibrated flood probability. The policy thresholds (0.50,
0.85) are lines in space. It passes the policy gate and settles into the outcome
row level with the band that caused it. Flows are also copied into the graph
window; when the window closes, one larger token carries the graph model's verdict
to the gate. Honeypot sessions travel a separate lane that skips both models but
not the policy. Nobody needs the architecture explained: they can see it.

`dashboard/design/mockup.html` is a working animated mock of this, driven by
recorded output of the real pipeline. Humans open it in a browser. You read the
sources in `dashboard/design/src/`.

## Two modes, never mixed up

- **Benchmark**: repeats the repository's own evaluation steps on a labelled file.
  Only the on-screen reveal order is shuffled. On NSL-KDD test data with the
  default models the confusion matrices are compared with the committed file and
  the screen says "matches" or "differs", whichever is true.
- **Live defense**: sends flows one at a time through the real `KronusSystem`
  (featurizer, both models, correlator, circuit breaker, OPA, logbook). Scores in
  this mode are different from the benchmark and the screen says why.

## Honesty (what makes the demo survive questions)

These are facts about the repository, measured before this spec was written. The
product shows them plainly. They are not embarrassing to show; hiding them is.

1. NSL-KDD has no IP addresses. The loader rebuilds hosts and uses the attack
   category to decide which rows share a source host, so graph-model scores on
   NSL-KDD (and UNSW-NB15) are strongly influenced by labels.
2. In file order or mixed traffic, both models score well below the benchmark.
3. The graph model only learned benign and port scan. Windows containing other
   traffic are not scored.
4. Graph "evidence" edges on these windows are mostly attention ties, so the UI
   says the model cannot tell which links mattered. The highlighted busiest host is
   a plain graph count and is labelled as one.
5. Blocks are records in memory. No firewall is touched.
6. Throughput is tens of flows per second on one process, far below the README
   target, because each policy decision starts an OPA process.
7. The explanation text comes from the repository's offline template, not an LLM.

## Not in scope

Authentication, multiple users, a database beyond the per-run SQLite log, packet
capture, model training from the UI, mobile layouts, editing the KRONUS code.

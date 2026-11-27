# Demonstration script

About seven minutes. Rehearse it on the machine you will present with. Numbers are
not written here on purpose: read them from the screen, because they come from your
models on your machine.

## Before you walk in

```bash
source .venv/bin/activate
python -m dashboard.server --check        # every line [ok]
(cd dashboard/web && npm run build)
python -m dashboard.server                # http://127.0.0.1:8800
```

Full screen, zoom 100 %, laptop plugged in, notifications off. Plug in the
projector and press **P** if the room washes out the dark theme. Keep
`dashboard/design/mockup.html` open in another tab as a last-resort backup, and say
that it is a recording if you ever show it.

Keys: **Space** pause, **→** one step, **H** honeypot, **P** projector, **Esc** close.

## The script

| Time | Do | Say |
|---|---|---|
| 0:00 | Set up screen | "Network attacks are caught here by two models, a decoy and a rule engine. I pick one dataset and we watch the whole system test it." Select NSL-KDD test set. Point at the hosts note: "This dataset has no addresses; the project rebuilds them, and the screen tells you." |
| 0:45 | Mode Benchmark, Start | "First, do the published results reproduce? Every dot of these histograms is a scored item. The reveal is shuffled; the evaluation is the repository's own." |
| 1:30 | Parity badge | Read what it says. "This compares the confusion matrix with the committed file." |
| 2:00 | Set up, mode Live defense, guided story, Start | "Now flow by flow through the real pipeline. Height is the model's flood probability. These lines are the policy. Where a flow lands is what the system did." |
| 2:30 | Calm → Flood | Let blocks appear. "Twenty blocks a minute and the circuit breaker stops it: a faulty model cannot block everything." |
| 3:15 | Space. Click a block | "Why was this blocked? These bars are SHAP values: how much each feature pushed the score." Read the narrative: "A template with the MITRE technique; no chatbot wrote it." Space. |
| 3:45 | Port scan | "Single flows look harmless. The graph model looks at who talks to whom in two-second windows." Point at the fan-out. If the tie warning shows: "It also tells us it cannot say which links mattered." Use speed 50 if time is short. |
| 4:45 | Second flood, Release a host | "A human can overrule it. The correction is logged and feeds drift monitoring." |
| 5:15 | Verify, Tamper | "Every action is in a hash chain. I edit one entry in a copy: verification finds exactly that entry." |
| 5:45 | Lull, H, simulate attacker (or real `ssh`) | "The project treats any session on the decoy as hostile, so it skips both models, but not the policy." |
| 6:15 | Evidence screen | "Eight datasets. Here it works, here it falls below target, here a result is not valid and we say so." |
| 6:45 | Close | "What I would improve next: real addresses for the graph model, a long-running policy engine for speed, and evaluation on mixed traffic." |

The honeypot is best in the lull or after the stream ends: just after a flood the
breaker may throttle it. If that happens it is a feature; say so.

## Questions an examiner may ask

| Question | Honest answer |
|---|---|
| Is this live network traffic? | No. It replays dataset rows through the real pipeline, with a replay clock. |
| Why do live scores differ from the benchmark? | The benchmark replays DoS rows and all other rows as two separate streams, as the repository's training does. Live mode sends one stream in the order shown, so the rate features see different neighbours. |
| NSL-KDD has no IPs. How does a graph model work? | The loader rebuilds hosts using the attack category, so graph scores there are strongly influenced by labels. Real-address datasets on the Evidence screen are the fairer test. |
| Why are some windows "port scan" during a flood? | The graph model was trained only on benign and port scan. Those windows are marked not scored. |
| Which edges made it decide? | On these windows attention is usually tied, so it cannot say. The busiest host shown is a simple count. |
| How fast is it? | Read the speed panel. It is far below the README target because each decision starts a new OPA process. |
| Does it block anyone? | No firewall changes. Blocks are records with a time limit and can be reversed. |
| Which LLM explains? | None in the demo. An offline template. |
| What did you build? | Say exactly what you did. This interface and its server were written with AI help from a specification; know how they work, and follow your college's rules on AI assistance. |

## Know this before you present (measured, not on screen)

Measured on 26 November 2026 in a clean Linux environment with default models
freshly trained from the repository (commit `ca58368`). Re-measure before quoting;
your weights may differ.

Changing only the line in `twin/nsl_kdd.py` that derives host addresses from the
attack category, with unchanged weights:

| Host rule | Graph model accuracy / F1 | Fast model F1 |
|---|---|---|
| as committed (uses the category) | 1.000 / 1.000 | 0.8179 |
| one shared source for every row | 0.5935 / 0.5788 | 0.4964 |
| a different source for every row | 0.9268 / 0.8683 | 0.0414 |

On the mixed test file, the fast model's F1 was 0.652 in file order (0.818 in the
benchmark procedure) and changed a lot with the assumed time between flows (0.714
at 5 ms, 0.485 at 100 ms, 0.197 at 500 ms). The graph model called all 225
file-order windows benign.

Tell your teammates about these. A paper or a viva that quotes the 1.000 without
the explanation is exposed.

## Optional: show the graph lane on real addresses

If you have the CIC-IDS2017 TrafficLabelling files (UNB requires a form) and ran
the repository's experiment:

```bash
python scripts/download_cicids2017.py --from-local <downloaded zip>
python scripts/run_cic_experiment.py          # writes models/experiments/cic_ids2017/
cp <one day>.pcap_ISCX.csv data/dashboard/datasets/
```

Restart the server, pick that file and the CIC-IDS2017 experiment models. The
screen will warn that these rows may overlap training data; read that aloud. Try it
before demo day.

## If something breaks

| Problem | Do |
|---|---|
| Page does not load | Check the terminal; run `--check`; rebuild the web app |
| Run shows an error banner | Read its message; usually OPA or a model file |
| Frozen screen | Reload the page: the run is restored from the server |
| Server died | Start it again, start the run again |
| Nothing works | Open `mockup.html`, say it is a recording of real output, continue |

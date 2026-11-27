---
name: kronus-pipeline
description: Load before writing or debugging dashboard Python that calls the KRONUS models, policy, logbook, honeypot or dataset loaders.
---
# Calling KRONUS safely
1. Open the real function before calling it; `dashboard/spec/01_REPO_FACTS.md` is a map, the code is the truth.
2. Replay time is explicit: pass `now=`/`ts=` from the scenario clock. Never use wall time for policy, TTL or the circuit breaker.
3. Model objects are shared between runs. Wrap them in per-session proxies; never assign attributes on them.
4. Anything sent to the browser must be built from `contract.py` models: convert numpy types, no NaN or infinity.
5. asyncio: the session lives on one loop in one thread; reach it only with `run_coroutine_threadsafe` under the step lock. Close servers, tasks and SQLite connections.
6. Debug with a ten-line script that calls the one function with real rows, not by guessing.
7. If a repo behaviour looks wrong, record it in `dashboard/progress/NOTES.md`. Do not patch code outside `dashboard/`.

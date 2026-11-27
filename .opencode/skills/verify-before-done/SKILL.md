---
name: verify-before-done
description: Load before saying a step, fix or phase is finished.
---
# Proof, not belief
1. Run the step's verify command now, after the last edit, and read the whole result.
2. For a screen: build, run the server, look at the screenshot, read the browser console.
3. Check the failure path too: bad input, ended run, server stopped.
4. Quote the real output in your report. If something was not run, say "not run".
5. Phase done means `GATE PASSED`, nothing less.

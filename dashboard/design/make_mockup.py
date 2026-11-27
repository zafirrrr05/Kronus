"""Builds design/mockup.html (one self-contained file) from design/src and the
recorded fixtures. Needs the web dependencies installed for the font files.

    python dashboard/design/make_mockup.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = HERE.parent / "web/src/fixtures"
MODULES = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "web/node_modules"


def lines(name):
    return [json.loads(x) for x in (FIX / name).read_text(encoding="utf-8").splitlines()]


def one(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def font(family, path, weight, extra=""):
    data = base64.b64encode((MODULES / path).read_bytes()).decode()
    return (f"@font-face{{font-family:'{family}';font-weight:{weight};{extra}"
            f"src:url(data:font/woff2;base64,{data}) format('woff2')}}\n")


def main() -> None:
    live = lines("live.ndjson")
    for m in live:
        if m["type"] == "tick":
            m["data"]["log_tail"] = m["data"]["log_tail"][-8:]
    bench = lines("benchmark.ndjson")
    for m in bench:
        if m["type"] == "bench_tick":
            m["data"]["items"] = [{"truth": i["truth"], "score": round(i["score"], 4)}
                                  for i in m["data"]["items"]]
    data = {"live": live, "bench": bench, "verdicts": one("verdicts.json"),
            "evidence": one("evidence.json"), "catalog": one("catalog.json"),
            "health": one("health.json"), "verify": one("verify.json"),
            "tamper": one("tamper.json")}
    css = font("Archivo Variable",
               "@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2", "100 900",
               "font-stretch:62% 125%;")
    for w in (400, 500):
        css += font("IBM Plex Mono",
                    f"@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-{w}-normal.woff2", w)
    src = HERE / "src"
    css += (src / "tokens.css").read_text() + (src / "styles.css").read_text()
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    scripts = "".join(f"<script>{(src / n).read_text()}</script>\n"
                      for n in ("stage.js", "graph.js", "hist.js", "app.js"))
    html = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>KRONUS mockup</title><style>{css}</style></head><body>"
            f"{(src / 'page.html').read_text()}<script>window.DATA={blob}</script>\n{scripts}"
            "</body></html>")
    (HERE / "mockup.html").write_text(html, encoding="utf-8")
    print(f"wrote mockup.html ({len(html) / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()

"""Command-line interface.

Examples::

    phishtriage samples/credential_harvest.eml
    phishtriage samples/ --format html --out reports/
    phishtriage suspicious.eml --format json --fail-on suspicious   # CI / SOAR gate
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .pipeline import analyse_file
from .report import batch_csv, to_html, to_json, to_markdown

RENDERERS = {"md": (to_markdown, ".md"), "json": (to_json, ".json"), "html": (to_html, ".html")}
SEVERITY = ["clean", "low-risk", "suspicious", "malicious"]


def _collect(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(p.glob("*.eml")))
        elif p.is_file():
            files.append(p)
        else:
            print(f"warning: {p} not found", file=sys.stderr)
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phishtriage", description="Triage suspicious .eml files.")
    ap.add_argument("paths", nargs="+", help=".eml files or directories containing them")
    ap.add_argument("-f", "--format", choices=RENDERERS, default="md", help="report format (default: md)")
    ap.add_argument("-o", "--out", help="write one report per email (plus summary.csv) to this directory")
    ap.add_argument("--fail-on", choices=SEVERITY[1:], help="exit code 2 if any email reaches this verdict")
    args = ap.parse_args(argv)

    files = _collect(args.paths)
    if not files:
        ap.error("no .eml files found")

    render, ext = RENDERERS[args.format]
    results = [analyse_file(f) for f in files]

    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for f, r in zip(files, results):
            (out / f"{f.stem}{ext}").write_text(render(r), encoding="utf-8")
        (out / "summary.csv").write_text(batch_csv(results), encoding="utf-8")
        for r in sorted(results, key=lambda x: -x["summary"]["score"]):
            print(f"{r['summary']['verdict']:<11} {r['summary']['score']:>3}  {r['meta']['source']}")
        print(f"\nReports written to {out}/")
    else:
        print("\n\n".join(render(r) for r in results))

    if args.fail_on:
        threshold = SEVERITY.index(args.fail_on)
        if any(SEVERITY.index(r["summary"]["verdict"]) >= threshold for r in results):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

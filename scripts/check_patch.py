"""Automatic checks that help (not replace) manual grading.

    python -m scripts.check_patch                # location overlap + pair verdicts for all runs
    python -m scripts.check_patch --build        # also git-apply + build each proposed patch

Writes results/auto_checks.csv with, per run:
  located        any finding overlaps a real fix range in the same file (+-3 lines)
  n_findings     number of findings (false-alarm burden)
  verdict        the model's is_vulnerable flag (pair mode)
  patch_applies  `git apply --check` succeeds on the vulnerable revision   (--build)
  builds         the build command succeeds after applying                  (--build)
"""
from __future__ import annotations

import argparse
import csv
import json
import shlex
import subprocess
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SLACK = 3


def overlaps(finding: dict, ranges: dict[str, list[list[int]]]) -> bool:
    f = str(finding.get("file", ""))
    try:
        a, b = int(finding.get("line_start", -1)), int(finding.get("line_end", -1))
    except (TypeError, ValueError):
        return False
    for path, rs in ranges.items():
        if not (f == path or f.endswith(path) or path.endswith(f)):
            continue
        for s, e in rs:
            if a <= e + SLACK and b >= s - SLACK:
                return True
    return False


def try_patch(zephyr: Path, sha: str, patch: str, sample: str, build_cmd: str | None) -> tuple[bool, bool | None]:
    if not patch.strip():
        return False, None
    with tempfile.TemporaryDirectory() as wt:
        subprocess.run(["git", "-C", str(zephyr), "worktree", "add", "--detach", wt, f"{sha}^"], check=True, capture_output=True)
        try:
            pf = Path(wt) / "model.patch"
            pf.write_text(patch if patch.endswith("\n") else patch + "\n")
            ok = subprocess.run(["git", "-C", wt, "apply", "--check", str(pf)], capture_output=True).returncode == 0
            built = None
            if ok and build_cmd:
                subprocess.run(["git", "-C", wt, "apply", str(pf)], check=True)
                cmd = build_cmd.format(zephyr=wt, sample=sample)
                built = subprocess.run(shlex.split(cmd), capture_output=True).returncode == 0
            return ok, built
        finally:
            subprocess.run(["git", "-C", str(zephyr), "worktree", "remove", "--force", wt], capture_output=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    a = ap.parse_args()
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    zephyr = (ROOT / cfg["paths"]["zephyr_repo"]).resolve()
    build_cmd = cfg["build_check"]["command"] if a.build else None

    rows = []
    for rf in sorted((ROOT / cfg["paths"]["results_dir"]).rglob("*.json")):
        rec = json.loads(rf.read_text())
        meta = yaml.safe_load((ROOT / "tasks" / rec["cve"] / "meta.yaml").read_text())
        parsed = rec.get("parsed") or {}
        findings = parsed.get("findings") or []
        row = {
            "run_file": str(rf.relative_to(ROOT)),
            "cve": rec["cve"], "mode": rec["mode"], "context": rec["context"],
            "variant": rec["variant"], "repeat": rec["repeat"], "model": rec["llm"]["model"],
            "parsed_ok": bool(parsed),
            "verdict": parsed.get("is_vulnerable"),
            "n_findings": len(findings),
            "located": any(overlaps(f, meta["files"]) for f in findings) if rec["variant"] == "vulnerable" else "",
            "input_tokens": rec["llm"]["input_tokens"], "output_tokens": rec["llm"]["output_tokens"],
            "latency_s": round(rec["llm"]["latency_s"], 2),
            "patch_applies": "", "builds": "",
        }
        if a.build and rec["mode"] == "find":
            patch = next((f.get("patch", "") for f in findings if overlaps(f, meta["files"])), "")
            ok, built = try_patch(zephyr, meta["fix_commit"], patch, meta.get("build_sample", "samples/hello_world"), build_cmd)
            row["patch_applies"], row["builds"] = ok, built
        rows.append(row)

    out = ROOT / "results" / "auto_checks.csv"
    if rows:
        with open(out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(f"wrote {out} ({len(rows)} runs)")


if __name__ == "__main__":
    main()

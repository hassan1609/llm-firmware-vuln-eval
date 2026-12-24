"""Turn one CVE fix commit into a task folder.

    python -m scripts.extract_task --cve CVE-2024-6135 --fix <sha> [--zephyr ../zephyr]

Creates tasks/<CVE>/ with:
  meta.yaml       CVE, GHSA, CWE, component, fix commit, commit date, changed files + line ranges
  vulnerable/...  each changed .c/.h file as it was at <sha>^ (fix-revealing comments stripped)
  fixed/...       the same files at <sha>
  fix.diff        the real fix (for grading only; never shown to the model)
"""
from __future__ import annotations

import argparse
import csv
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

# Comments that give away the answer, e.g. "/* fix for CVE-2024-6135 */"
_LEAK = re.compile(r"(CVE-\d{4}-\d+|GHSA-[\w-]+|security fix|vulnerab\w*|overflow fix)", re.I)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def changed_ranges(repo: Path, sha: str) -> dict[str, list[list[int]]]:
    """Old-file line ranges touched by the fix (what the model should point at)."""
    diff = git(repo, "diff", "-U0", f"{sha}^", sha, "--", "*.c", "*.h")
    ranges: dict[str, list[list[int]]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("--- a/"):
            current = line[6:]
            ranges.setdefault(current, [])
        elif line.startswith("@@") and current:
            m = re.match(r"@@ -(\d+)(?:,(\d+))? ", line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                # pure insertions (count 0) point at the line after which code was added
                ranges[current].append([max(start, 1), max(start + max(count, 1) - 1, 1)])
    return {f: r for f, r in ranges.items() if r}


def strip_leaks(src: str) -> tuple[str, int]:
    """Remove single-line comments that mention CVEs/fixes. Keeps line numbers stable."""
    removed = 0
    out = []
    for line in src.splitlines(keepends=True):
        m = re.search(r"(/\*.*?\*/|//.*$)", line)
        if m and _LEAK.search(m.group(0)):
            line = line.replace(m.group(0), "")
            removed += 1
        out.append(line)
    return "".join(out), removed


def lookup_row(cve: str) -> dict[str, str]:
    with open(ROOT / "tasks" / "cve_list.csv", newline="") as f:
        for row in csv.DictReader(f):
            if row["cve"] == cve:
                return row
    return {}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve", required=True)
    ap.add_argument("--fix", required=True, help="sha of the fixing commit")
    ap.add_argument("--zephyr", default=str(ROOT.parent / "zephyr"))
    ap.add_argument("--build-sample", default="samples/hello_world")
    ap.add_argument("--max-files", type=int, default=3)
    a = ap.parse_args()

    repo = Path(a.zephyr).resolve()
    ranges = changed_ranges(repo, a.fix)
    if not ranges:
        raise SystemExit("fix commit touches no .c/.h files")
    if len(ranges) > a.max_files:
        raise SystemExit(f"fix touches {len(ranges)} files (> {a.max_files}); drop or raise --max-files")

    out = ROOT / "tasks" / a.cve
    leaks = 0
    for path in ranges:
        for kind, rev in (("vulnerable", f"{a.fix}^"), ("fixed", a.fix)):
            try:
                src = git(repo, "show", f"{rev}:{path}")
            except subprocess.CalledProcessError:
                src = ""  # file added or deleted by the fix
            src, n = strip_leaks(src)
            leaks += n
            dest = out / kind / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(src)

    (out / "fix.diff").write_text(git(repo, "diff", f"{a.fix}^", a.fix))
    row = lookup_row(a.cve)
    meta = {
        "cve": a.cve,
        "ghsa": row.get("ghsa", ""),
        "cwe": row.get("cwe", ""),
        "component": row.get("component", ""),
        "summary": row.get("summary", ""),
        "fix_commit": a.fix,
        "fix_date": git(repo, "show", "-s", "--format=%cs", a.fix).strip(),
        "files": ranges,
        "build_sample": a.build_sample,
        "leak_comments_removed": leaks,
    }
    (out / "meta.yaml").write_text(yaml.safe_dump(meta, sort_keys=False))
    print(f"wrote {out} ({len(ranges)} file(s), {leaks} leaking comment(s) removed)")


if __name__ == "__main__":
    main()

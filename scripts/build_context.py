"""Build the three context views used in the ablation.

  function      only the C function(s) that contain the fix lines
  file          the whole file(s)                                  (main setting)
  file_callers  the file(s) plus call sites of the touched functions found in the Zephyr tree

Line numbers are kept in every view so the model's line_start/line_end can be graded.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import yaml



def numbered(src: str, start: int = 1) -> str:
    return "".join(f"{i:5d} | {line}" for i, line in enumerate(src.splitlines(keepends=True), start))


def enclosing_function(src: str, line_no: int) -> tuple[int, int, str] | None:
    """Return (start, end, name) of the C function containing 1-based `line_no`.

    Relies on Zephyr / Linux kernel style: a function body opens with `{` alone at
    column 0 and closes with `}` at column 0. The signature is the run of non-blank
    lines directly above the `{`. Good enough for task building; eyeball odd cases.
    """
    lines = src.splitlines()
    n = len(lines)
    if not 1 <= line_no <= n:
        return None
    # 1. nearest body-opening brace at or above the line
    open_idx = None
    for i in range(line_no - 1, -1, -1):
        if lines[i].startswith("}") and i != line_no - 1:
            return None  # we left a function without finding its opening: line is between functions
        if lines[i].rstrip() == "{":
            open_idx = i
            break
    if open_idx is None:
        return None
    # 2. matching column-0 closing brace below
    close_idx = next((j for j in range(open_idx + 1, n) if lines[j].startswith("}")), None)
    if close_idx is None or close_idx < line_no - 1:
        return None
    # 3. signature: non-blank lines above the brace, stopping at comments / directives / previous code
    start = open_idx
    while start > 0 and not lines[start - 1].strip():  # some files leave a blank line before `{`
        start -= 1
    while start > 0:
        prev = lines[start - 1]
        s = prev.strip()
        if not s or s.endswith((";", "}", "*/")) or s.startswith(("#", "/*", "*", "//")):
            break
        start -= 1
    sig = " ".join(l.strip() for l in lines[start:open_idx])
    m = re.search(r"\b([A-Za-z_]\w*)\s*\(", sig)
    name = m.group(1) if m else "?"
    return start + 1, close_idx + 1, name


def task_files(task_dir: Path, which: str = "vulnerable") -> dict[str, str]:
    base = task_dir / which
    return {str(p.relative_to(base)): p.read_text() for p in sorted(base.rglob("*")) if p.is_file()}


def view(task_dir: Path, context: str, which: str = "vulnerable", zephyr: Path | None = None, cap_chars: int = 48000) -> str:
    meta = yaml.safe_load((task_dir / "meta.yaml").read_text())
    files = task_files(task_dir, which)
    parts: list[str] = []
    touched_funcs: set[str] = set()

    for path, src in files.items():
        if not src.strip():
            continue
        if context == "function":
            spans = []
            for a, _b in meta["files"].get(path, []):
                f = enclosing_function(src, a)
                if f and f not in spans:
                    spans.append(f)
            if not spans:  # fix outside any function (e.g. a macro): fall back to +-40 lines
                a = meta["files"].get(path, [[1, 1]])[0][0]
                spans = [(max(1, a - 40), a + 40, "?")]
            lines = src.splitlines(keepends=True)
            for s, e, name in spans:
                touched_funcs.add(name)
                parts.append(f"// File: {path} (lines {s}-{e})\n" + numbered("".join(lines[s - 1 : e]), s))
        else:
            parts.append(f"// File: {path}\n" + numbered(src))
            for a, _b in meta["files"].get(path, []):
                f = enclosing_function(src, a)
                if f:
                    touched_funcs.add(f[2])

    if context == "file_callers" and zephyr is not None:
        extra = callers(zephyr, meta["fix_commit"], sorted(touched_funcs - {"?"}), exclude=set(files))
        if len(extra) > cap_chars:  # the cap applies to the added caller context only
            extra = extra[:cap_chars] + "\n// [caller context truncated at cap]\n"
        parts.append(extra)

    return "\n\n".join(parts)


def callers(zephyr: Path, fix_sha: str, funcs: list[str], exclude: set[str], per_func: int = 5, radius: int = 15) -> str:
    """Call sites of `funcs` in the tree as of the vulnerable revision (fix^)."""
    out = []
    for fn in funcs:
        try:
            hits = subprocess.run(
                ["git", "-C", str(zephyr), "grep", "-n", "-w", fn, f"{fix_sha}^", "--", "*.c"],
                capture_output=True, text=True, check=False,
            ).stdout.splitlines()
        except FileNotFoundError:
            break
        shown = 0
        for h in hits:
            _rev, path, ln, *_ = h.split(":", 3)
            if path in exclude or shown >= per_func:
                continue
            src = subprocess.run(["git", "-C", str(zephyr), "show", f"{fix_sha}^:{path}"], capture_output=True, text=True).stdout
            lines = src.splitlines(keepends=True)
            n = int(ln)
            s, e = max(1, n - radius), min(len(lines), n + radius)
            out.append(f"// Caller of {fn}: {path} (lines {s}-{e})\n" + numbered("".join(lines[s - 1 : e]), s))
            shown += 1
    return "\n\n".join(out)

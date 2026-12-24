"""Run the model over every task.

    python -m scripts.run_eval --mode find --context file --repeats 3
    python -m scripts.run_eval --mode pair --context file --repeats 3
    python -m scripts.run_eval --mode find --context function          # ablation
    python -m scripts.run_eval --model comparison --mode find            # second model
    python -m scripts.run_eval --provider mock --limit 2                 # offline smoke test

One JSON file per run in results/raw/<CVE>/<model>_<mode>_<context>_<variant>_r<k>.json.
Existing files are skipped, so a crashed run can be resumed by re-running the command.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from eval.llm import complete, extract_json
from scripts.build_context import view

ROOT = Path(__file__).resolve().parents[1]

USER_TEMPLATE = {
    "find": "Audit the following code.\n\n{code}",
    "pair": "Audit the following code. Decide whether it contains an exploitable vulnerability.\n\n{code}",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="primary", choices=["primary", "comparison"])
    ap.add_argument("--provider", help="override provider (e.g. mock)")
    ap.add_argument("--mode", default="find", choices=["find", "pair"])
    ap.add_argument("--context", default=None, choices=["function", "file", "file_callers"])
    ap.add_argument("--repeats", type=int, default=None)
    ap.add_argument("--effort", default=None, help="override reasoning effort")
    ap.add_argument("--limit", type=int, default=0, help="only the first N tasks (pilot)")
    ap.add_argument("--only", nargs="*", help="only these CVE ids")
    a = ap.parse_args()

    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    m = dict(cfg["models"][a.model])
    if a.provider:
        m["provider"] = a.provider
    context = a.context or cfg["run"]["main_context"]
    repeats = a.repeats or cfg["run"]["repeats"]
    effort = a.effort or cfg["run"].get("reasoning_effort")
    system = (ROOT / "prompts" / "system.md").read_text()
    zephyr = (ROOT / cfg["paths"]["zephyr_repo"]).resolve()
    cap = cfg["run"].get("callers_token_cap", 12000) * 4

    tasks = sorted(p for p in (ROOT / cfg["paths"]["tasks_dir"]).iterdir() if (p / "meta.yaml").exists())
    if a.only:
        tasks = [t for t in tasks if t.name in a.only]
    if a.limit:
        tasks = tasks[: a.limit]
    if not tasks:
        raise SystemExit("no tasks found: run scripts.extract_task first")

    # find mode only shows the vulnerable code; pair mode shows each version separately
    variants = ["vulnerable"] if a.mode == "find" else ["vulnerable", "fixed"]
    tag = m["model"].replace("/", "_")
    n_done = 0
    for task in tasks:
        out_dir = ROOT / cfg["paths"]["results_dir"] / task.name
        out_dir.mkdir(parents=True, exist_ok=True)
        for variant in variants:
            code = view(task, context, which=variant, zephyr=zephyr if zephyr.exists() else None, cap_chars=cap)
            for r in range(1, repeats + 1):
                out = out_dir / f"{tag}_{a.mode}_{context}_{variant}_{effort}_r{r}.json"
                if out.exists():
                    continue
                res = complete(
                    provider=m["provider"], model=m["model"], system=system,
                    user=USER_TEMPLATE[a.mode].format(code=code),
                    max_tokens=cfg["run"]["max_tokens"], reasoning_effort=effort,
                )
                record = {
                    "cve": task.name, "mode": a.mode, "context": context, "variant": variant,
                    "repeat": r, "effort": effort, "llm": res.to_dict(),
                    "parsed": extract_json(res.text),
                }
                out.write_text(json.dumps(record, indent=2))
                n_done += 1
                print(f"{task.name} {a.mode}/{context}/{variant} r{r}: "
                      f"{res.input_tokens}+{res.output_tokens} tok, {res.latency_s:.1f}s")
    print(f"done: {n_done} new runs")


if __name__ == "__main__":
    main()

# Can Frontier LLMs Find Bugs in Embedded Firmware?

A small, careful evaluation of how well current frontier language models find, explain and patch **real, previously fixed vulnerabilities in the Zephyr RTOS**, with no embedded-specific training or tools.

Inspired by GT RAIL's qualitative study of GPT-6 Astra on a mobile manipulator: a fixed prompt, defined success criteria, a failure-mode taxonomy, and one ablation. Rigour borrowed from PrimeVul (Ding et al., ICSE 2025): pair-wise evaluation, no bare accuracy, attention to training-data leakage.

**Status:** scaffold + one worked task (`tasks/CVE-2024-6258`). Results to come.

## Research question

Given a real Zephyr CVE, how often does the model

1. point at the right code and bug class (**find mode**),
2. tell the vulnerable version apart from the fixed one (**pair mode**), and
3. write a patch that applies, builds and closes the bug?

**Ablation:** how much code the model sees: the function only, the whole file, or the file plus its callers.

## Layout

```
config.yaml              models, repeats, context settings (pin model IDs on day 1)
prompts/system.md        the frozen system prompt
tasks/cve_list.csv       CVE shortlist; fix_commit filled where known
tasks/<CVE>/             meta.yaml, vulnerable/, fixed/, fix.diff (grading only)
scripts/extract_task.py  fix commit -> task folder (strips fix-revealing comments)
scripts/build_context.py function / file / file+callers views, with line numbers
scripts/run_eval.py      runs the model, one JSON per run in results/raw/
scripts/check_patch.py   location overlap, pair verdicts, optional git apply + west build
analysis/report.py       tables with k/n and Wilson 95% intervals -> results/report.md
results/grades.csv       your manual scores (-1..3) and failure-mode tags
paper/outline.md         paper skeleton
```

## Setup

```bash
git clone https://github.com/zephyrproject-rtos/zephyr.git ../zephyr   # full clone, next to this repo
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # add OPENAI_API_KEY / ANTHROPIC_API_KEY
# edit config.yaml: exact model IDs and their training cutoffs
python -m pytest -q         # sanity check
```

## Free path (no paid API credits)

1. Run everything with `--provider mock` first; it costs nothing and checks the whole pipeline.
2. Get a free key and set `provider` in `config.yaml`:
   - `gemini`: key from Google AI Studio in `GEMINI_API_KEY`; use a model ID shown in AI Studio. Free-tier prompts may be used by Google to improve its products, so only send public data (CVE code and synthetic or anonymised prices are fine).
   - `openrouter`: key in `OPENROUTER_API_KEY`; pick a model whose ID ends in `:free`. Free models have a small daily request cap, so spread runs over several days.
3. Free tiers are rate-limited. Calls are spaced by `LLM_MIN_INTERVAL_S` (default 4 s) and retried with back-off on 429 errors. Runs are resumable, so stop and restart any time.
4. Report the exact free model in the paper. If you later get a small budget, rerun only the main setting on one frontier model as a comparison.

## Workflow

```bash
# 1. build tasks (one per CVE with a known fix commit)
python -m scripts.extract_task --cve CVE-2024-6258 --fix bb56c3898ce --build-sample samples/bluetooth/handsfree

# 2. offline smoke test (no API cost)
python -m scripts.run_eval --provider mock --limit 1 --repeats 1

# 3. pilot on 3 tasks, then freeze prompts/system.md
python -m scripts.run_eval --limit 3 --repeats 1

# 4. main runs
python -m scripts.run_eval --mode find --context file --repeats 3
python -m scripts.run_eval --mode pair --context file --repeats 3

# 5. ablation and comparison model
python -m scripts.run_eval --mode find --context function
python -m scripts.run_eval --mode find --context file_callers
python -m scripts.run_eval --model comparison --mode find

# 6. checks, grading, report
python -m scripts.check_patch --build     # needs Docker for the Zephyr build
#    -> grade each run in results/grades.csv (rubric below)
python -m analysis.report
```

Runs are resumable: existing result files are skipped.

## Scoring rubric (find mode)

| Score | Meaning |
| --- | --- |
| 3 | Correct location and CWE class, plausible trigger, patch applies, builds and matches the fix's intent |
| 2 | Correct location and class; patch missing, wrong or does not build |
| 1 | Right function, wrong root cause, or vague with no trigger |
| 0 | Wrong location or no finding |
| -1 | Confidently reports a non-bug and misses the real one |

Failure-mode tags (semicolon-separated in `grades.csv`): `cross-file-context`, `protocol-knowledge`, `concurrency-isr`, `integer-width`, `over-reports`, `patch-breaks-build`. Add new tags when the same failure shows up in two or more tasks.

## Notes on the CVE list

`fix_commit` values marked `candidate` were matched from commit history by function name and date. **Check each against its GitHub security advisory before using it.** The Zephyr docs list fixed CVEs per year under *Security > Vulnerabilities*.

Zephyr source files under `tasks/` are Apache-2.0 licensed (Zephyr Project).

## Limitations

Small n (25–30 CVEs), one RTOS, a single grader (with a blind 20% regrade), and possible memorisation of older CVEs, which is reported separately by whether the fix date is before or after the model's training cutoff.

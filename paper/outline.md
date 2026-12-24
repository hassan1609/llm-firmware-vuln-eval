# Paper outline (4–6 pages)

**Working title:** Can Frontier LLMs Find Bugs in Embedded Firmware? An Evaluation on Real Zephyr RTOS CVEs

1. **Introduction** — why RTOS code matters (billions of MCUs, C, memory safety); the question; three findings in one sentence each.
2. **Related work** — PrimeVul and the problems with older vuln-detection benchmarks; LLM vuln-detection studies; the GT RAIL Astra-style qualitative model study.
3. **Task set** — how CVEs were chosen (single fix commit, ≤3 files), extraction, leak stripping, pre/post training-cutoff split. Table: CVEs by component and CWE.
4. **Protocol** — fixed prompt, find and pair modes, 3 repeats, the context ablation, models and dates.
5. **Results** — headline table (find rate, full-fix rate, pair-correct, false alarms, cost); before/after-cutoff split; ablation.
6. **Failure modes** — taxonomy with counts and 4–6 short case studies (code excerpt + model answer).
7. **Limitations** — small n, one RTOS, single grader, candidate fix commits, possible memorisation.
8. **Conclusion** — what this means for using LLMs in embedded security review.

Appendix: full prompt, per-task table, grading rubric.

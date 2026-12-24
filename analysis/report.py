"""Headline tables for the paper.

    python -m analysis.report

Inputs:  results/grades.csv (your manual scores, -1..3) and results/auto_checks.csv
Output:  results/report.md (Markdown tables you can paste into the paper)

All rates are given as k/n with a Wilson 95% interval, never as bare accuracy.
"""
from __future__ import annotations

import math
from pathlib import Path

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[1]


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if n == 0:
        return "0/0"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k}/{n} ({p:.0%}, 95% CI {max(0, c - h):.0%}-{min(1, c + h):.0%})"


def task_meta() -> pd.DataFrame:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    rows = []
    for m in (ROOT / "tasks").glob("*/meta.yaml"):
        d = yaml.safe_load(m.read_text())
        rows.append({"cve": d["cve"], "component": d.get("component", ""), "cwe": d.get("cwe", ""), "fix_date": str(d.get("fix_date", ""))})
    df = pd.DataFrame(rows, columns=["cve", "component", "cwe", "fix_date"])
    cutoff = str(cfg["models"]["primary"].get("training_cutoff", "9999-12"))
    df["after_cutoff"] = df["fix_date"].str[:7] > cutoff
    return df


def find_table(g: pd.DataFrame) -> list[str]:
    """Per (model, context): find rate, full-fix rate, consistency over tasks."""
    out = ["| Model | Context | Find rate (mean score >= 2) | Full fix (score 3) | Hallucinated (any -1) | All repeats agree |", "| --- | --- | --- | --- | --- | --- |"]
    for (model, ctx), d in g[g["mode"] == "find"].groupby(["model", "context"]):
        per = d.groupby("cve")["score"].agg(["mean", "min", "max", lambda s: (s == 3).mean()])
        n = len(per)
        out.append(
            f"| {model} | {ctx} | {wilson(int((per['mean'] >= 2).sum()), n)} | {wilson(int((per.iloc[:, 3] >= 0.5).sum()), n)} "
            f"| {wilson(int((per['min'] == -1).sum()), n)} | {wilson(int((per['min'] == per['max']).sum()), n)} |"
        )
    return out


def pair_table(a: pd.DataFrame) -> list[str]:
    """PrimeVul-style: correct only if vulnerable->True AND fixed->False (majority over repeats)."""
    out = ["| Model | Context | Pair-correct | Says vulnerable on fixed code |", "| --- | --- | --- | --- |"]
    p = a[a["mode"] == "pair"].copy()
    if p.empty:
        return out + ["| - | - | no pair runs yet | |"]
    p["v"] = p["verdict"].astype(str).str.lower() == "true"
    maj = p.groupby(["model", "context", "cve", "variant"])["v"].mean().unstack("variant")
    for (model, ctx), d in maj.groupby(level=[0, 1]):
        ok = ((d["vulnerable"] > 0.5) & (d["fixed"] < 0.5)).sum()
        fp = (d["fixed"] > 0.5).sum()
        out.append(f"| {model} | {ctx} | {wilson(int(ok), len(d))} | {wilson(int(fp), len(d))} |")
    return out


def breakdown(g: pd.DataFrame, meta: pd.DataFrame, by: str) -> list[str]:
    d = g[(g["mode"] == "find")].merge(meta, on="cve", how="left")
    per = d.groupby(["model", by, "cve"])["score"].mean().reset_index()
    out = [f"| Model | {by} | Find rate |", "| --- | --- | --- |"]
    for (model, key), x in per.groupby(["model", by]):
        out.append(f"| {model} | {key} | {wilson(int((x['score'] >= 2).sum()), len(x))} |")
    return out


def cost_table(a: pd.DataFrame) -> list[str]:
    out = ["| Model | Mode | Context | Mean input tok | Mean output tok | Mean latency (s) |", "| --- | --- | --- | --- | --- | --- |"]
    for (m, mode, ctx), d in a.groupby(["model", "mode", "context"]):
        out.append(f"| {m} | {mode} | {ctx} | {d['input_tokens'].mean():.0f} | {d['output_tokens'].mean():.0f} | {d['latency_s'].mean():.1f} |")
    return out


def failure_modes(g: pd.DataFrame) -> list[str]:
    fm = g["failure_modes"].dropna().astype(str).str.split(";").explode().str.strip()
    fm = fm[fm != ""]
    out = ["| Failure mode | Runs |", "| --- | --- |"]
    for k, v in fm.value_counts().items():
        out.append(f"| {k} | {v} |")
    return out


def main() -> None:
    grades = pd.read_csv(ROOT / "results" / "grades.csv")
    auto_path = ROOT / "results" / "auto_checks.csv"
    auto = pd.read_csv(auto_path) if auto_path.exists() else pd.DataFrame(columns=["mode"])
    meta = task_meta()
    md = ["# Results", ""]
    if not grades.empty:
        grades["score"] = pd.to_numeric(grades["score"], errors="coerce")
        g = grades.dropna(subset=["score"])
        md += ["## Find mode", "", *find_table(g), ""]
        md += ["## By component", "", *breakdown(g, meta, "component"), ""]
        md += ["## Before vs after model training cutoff", "", *breakdown(g, meta, "after_cutoff"), ""]
        md += ["## Failure modes", "", *failure_modes(g), ""]
        if "regrade_score" in g and g["regrade_score"].notna().any():
            r = g.dropna(subset=["regrade_score"])
            md += [f"Regrade agreement: {wilson(int((r['score'] == r['regrade_score']).sum()), len(r))}", ""]
    else:
        md += ["(no manual grades yet: fill results/grades.csv)", ""]
    if not auto.empty:
        md += ["## Pair mode", "", *pair_table(auto), ""]
        md += ["## Cost", "", *cost_table(auto), ""]
    out = ROOT / "results" / "report.md"
    out.write_text("\n".join(md))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

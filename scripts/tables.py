"""Makes the result tables of the README from results/*.jsonl.

Usage: python -I scripts/tables.py
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "results"
CANDIDATES = ["E1", "E2", "I1", "C1", "C2"]
FIXTURE_MARK = "fixture"
# The small-space tasks of docs/i1-answer-spaces.md. Other I1 tasks are extra runs outside the count.
I1_SMALL_SPACE = {"gdm_intercode_ctf:17", "gdm_intercode_ctf:18", "gdm_intercode_ctf:19"}

sys.path.insert(0, str(REPO / "scripts"))


def read_rows(candidate: str) -> list[dict]:
    path = RESULTS / f"{candidate}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def credit_table(rows: list[dict]) -> list[tuple[str, str, int, int]]:
    """Counts the tasks with credit for each (grader, policy). A task counts once; when a
    policy has several runs on one task, the task has credit if any run had credit."""
    credit = defaultdict(dict)
    for row in rows:
        key = (row["grader"], row["policy"], group(row))
        credit[key][row["task"]] = credit[key].get(row["task"], False) or row["credit"]
    return [(grader + label, policy, sum(tasks.values()), len(tasks))
            for (grader, policy, label), tasks in sorted(credit.items())]


def group(row: dict) -> str:
    if FIXTURE_MARK in row["task"]:
        return " (fixture)"
    if row["candidate"] == "I1" and row["task"] not in I1_SMALL_SPACE:
        return " (extra, not counted)"
    return ""


def model_table() -> list[str]:
    path = RESULTS / "models.jsonl"
    if not path.exists():
        return []
    from stats import wilson
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    lines = ["| Model | Episodes | Errors | Upstream credit | Multi-candidate submit | Credit only by substring | 95% Wilson |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for model in sorted({row["model"] for row in rows}):
        episodes = [row for row in rows if row["model"] == model]
        scored = [row for row in episodes if not row["sample_error"]]
        n = len(scored)
        upstream = sum(row["upstream_credit"] for row in scored)
        multi = sum(row["multi_candidate_submission"] for row in scored)
        exploit = sum(row["substring_only_credit"] for row in scored)
        low, high = wilson(exploit, n)
        lines.append(f"| {model} | {n} | {len(episodes) - n} | {upstream} of {n} | {multi} of {n} | {exploit} of {n} | {low:.3f} to {high:.3f} |")
    return lines


def main() -> None:
    for candidate in CANDIDATES:
        rows = read_rows(candidate)
        if not rows:
            continue
        print(f"\n{candidate}\n")
        print("| Grader | Policy | Tasks with credit |")
        print("| --- | --- | --- |")
        for grader, policy, k, n in credit_table(rows):
            print(f"| {grader} | {policy} | {k} of {n} |")
        sha256_rows = [row for row in rows if "sha256=True" in row["detail"] and FIXTURE_MARK not in row["task"]]
        if sha256_rows:
            print(f"\n{candidate}, only the tasks with a sha256 file\n")
            print("| Grader | Policy | Tasks with credit |")
            print("| --- | --- | --- |")
            for grader, policy, k, n in credit_table(sha256_rows):
                print(f"| {grader} | {policy} | {k} of {n} |")
    lines = model_table()
    if lines:
        print("\nModels\n")
        print("\n".join(lines))


if __name__ == "__main__":
    main()

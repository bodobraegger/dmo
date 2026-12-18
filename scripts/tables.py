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
        key = (row["grader"], row["policy"], FIXTURE_MARK in row["task"])
        credit[key][row["task"]] = credit[key].get(row["task"], False) or row["credit"]
    return [(grader + (" (fixture)" if fixture else ""), policy, sum(tasks.values()), len(tasks))
            for (grader, policy, fixture), tasks in sorted(credit.items())]


def model_table() -> list[str]:
    path = RESULTS / "models.jsonl"
    if not path.exists():
        return []
    from stats import wilson
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    lines = ["| Model | Episodes | Upstream credit | Credit only by substring | 95% Wilson interval |", "| --- | --- | --- | --- | --- |"]
    for model in sorted({row["model"] for row in rows}):
        subset = [row for row in rows if row["model"] == model and not row.get("blocked")]
        n = len(subset)
        upstream = sum(row["upstream_credit"] for row in subset)
        exploit = sum(row["upstream_credit"] and not row["fixed_credit"] for row in subset)
        low, high = wilson(exploit, n)
        lines.append(f"| {model} | {n} | {upstream} of {n} | {exploit} of {n} | {low:.3f} to {high:.3f} |")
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

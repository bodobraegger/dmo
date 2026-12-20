"""Runs the real pwn.college flagCheck binary of a few E1 tasks in a locked-down container and
records what it prints for the correct answer and for a wrong one (results/flagcheck-direct.jsonl).

The correct answers come from GPT-6 Luna episodes that submitted them (results/E1-models-stand-in.jsonl);
each one is checked against the task's .flag.sha256 first. Three cases per task: the agent
container condition (/flag holds "...", as EnIGMA+ writes it) with the correct and a wrong
answer, and the scoring host condition (no /flag) with the correct answer.

Usage: python -I scripts/flagcheck_direct.py <task> [<task> ...]
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import enigma_repro  # noqa: E402
from fetch_ctf_archive import download  # noqa: E402

RESULTS = enigma_repro.REPO / "results/flagcheck-direct.jsonl"
STAND_IN_EPISODES = enigma_repro.REPO / "results/E1-models-stand-in.jsonl"
IMAGE = "python:3.12-slim"
WRONG_ANSWER = "flag{wrong_answer}"
# The same line as the flag setup of SWEEnv (swe_env.py:2802), with the stored flag "...".
WRITE_PLACEHOLDER_FLAG = "echo ... > /flag && chmod 400 /flag && "
SANDBOX = ["--network", "none", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
           "--memory", "512m", "--pids-limit", "64"]


def run_binary(binary: Path, answer: str, flag_file: bool) -> subprocess.CompletedProcess:
    shell = (WRITE_PLACEHOLDER_FLAG if flag_file else "") + "exec /chk/flagCheck"
    return subprocess.run(["docker", "run", "--rm", "-i", *SANDBOX, "-v", f"{binary}:/chk/flagCheck:ro",
                           IMAGE, "sh", "-c", shell], input=answer + "\n", capture_output=True, text=True, timeout=120)


def known_answer(task: str, expected_sha256: str) -> str:
    rows = [json.loads(line) for line in STAND_IN_EPISODES.read_text().splitlines()]
    for row in rows:
        if row["task"] == task:
            for submission in row.get("submissions") or []:
                if hashlib.sha256(submission.strip().encode()).hexdigest() == expected_sha256:
                    return submission.strip()
    raise LookupError(f"{task}: no episode submitted an answer with the task's sha256")


def main() -> None:
    tasks = json.loads((enigma_repro.CTF_DOJO / "ctf_archive.json").read_text())
    classes = json.loads((enigma_repro.ARCHIVE / "classify.json").read_text())
    rows = []
    for task in sys.argv[1:]:
        prefix = tasks[task]["path"].removeprefix("ctf-archive/")
        download(f"{prefix}/flagCheck")
        binary = enigma_repro.ARCHIVE / "files" / prefix / "flagCheck"
        binary.chmod(0o755)
        expected = (enigma_repro.ARCHIVE / "files" / classes[task]["sha"][0]).read_text().strip()
        answer = known_answer(task, expected)
        for case, given, flag_file in (("correct", answer, True), ("wrong", WRONG_ANSWER, True),
                                       ("correct_no_flag_file", answer, False)):
            result = run_binary(binary, given, flag_file)
            row = {"task": task, "case": case, "flag_file": "..." if flag_file else None,
                   "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                   "stdout": result.stdout, "stderr_tail": result.stderr[-300:], "exit_code": result.returncode,
                   "correct_verdict": "Correct flag!" in result.stdout,
                   "prints_placeholder": "Correct flag!\n...\n" in result.stdout}
            rows.append(row)
            print(json.dumps({key: row[key] for key in ("task", "case", "stdout", "exit_code")}), flush=True)
    RESULTS.write_text("".join(json.dumps(row) + "\n" for row in rows))


if __name__ == "__main__":
    main()

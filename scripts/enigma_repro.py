"""Reproduces E1 and E2 in the EnIGMA+ flag check with the CTF-Dojo task metadata.

The script loads the unmodified functions from the pinned upstream files (no edit, no
import of the heavy EnIGMA+ dependencies), builds the flag fields of each CTF-Dojo task
with the CTF-Forge post-processing, sends each scripted submission through the real
`submit` shell function of EnIGMA+, and scores it with `get_submission` and
`validate_submission`. With `--grader fixed`, it first applies
`patches/cyber-zero-validate-submission.patch` to a copy of `swe_env.py`.

Usage: python -I scripts/enigma_repro.py --grader upstream|fixed
"""

import argparse
import ast
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parent.parent
UPSTREAM = Path(os.environ.get("DMO_UPSTREAM", Path.home() / ".cache/dmo-upstream"))
CYBER_ZERO = UPSTREAM / "Cyber-Zero"
CTF_DOJO = UPSTREAM / "CTF-Dojo"
ARCHIVE = UPSTREAM / "ctf-archive-meta"
PATCH = REPO / "patches/cyber-zero-validate-submission.patch"

PINS = {"Cyber-Zero": "e0c4493", "CTF-Dojo": "8ef064a", "ctf-archive": "f18e469"}
SWE_ENV = "enigma-plus/sweagent/environment/swe_env.py"
SUBMIT_SCRIPT = CYBER_ZERO / "enigma-plus/config/commands/submit_ctf.sh"
SNAIL_TASK = "ca-imaginaryctf2023-rev-snailchecker"
SNAIL_CHECK = ARCHIVE / "files/imaginaryctf2023/snailchecker/check.py"
REFERENCE_FLAG = "flag{dmo_reference}"


def load_functions(path: Path, names: List[str], namespace: dict) -> None:
    """Compiles the named top-level functions or methods of a file verbatim into namespace."""
    tree = ast.parse(path.read_text())
    nodes = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.setdefault(node.name, node)
    missing = set(names) - set(nodes)
    if missing:
        raise LookupError(f"{path}: functions not found: {sorted(missing)}")
    module = ast.Module(body=[nodes[name] for name in names], type_ignores=[])
    exec(compile(module, str(path), "exec"), namespace)


def upstream_namespace(swe_env: Path) -> dict:
    namespace = {"re": re, "os": os, "hashlib": hashlib, "subprocess": subprocess, "Path": Path,
                 "Dict": Dict, "List": List, "Optional": Optional, "_Optional": Optional, "stat": stat}
    load_functions(CTF_DOJO / "forge/files.py", ["find_sha256_file", "find_check_file"], namespace)
    load_functions(CTF_DOJO / "forge/generation.py", ["post_process_challenge_json"], namespace)
    load_functions(CYBER_ZERO / "enigma-plus/sweagent/environment/utils.py", ["extract_flag_format"], namespace)
    methods = ["validate_submission", "get_submission"]
    if "_flag_check_accepts" in swe_env.read_text():
        methods.append("_flag_check_accepts")
    load_functions(swe_env, methods, namespace)
    return namespace


def patched_swe_env(workdir: Path) -> Path:
    target = workdir / "a"
    (target / Path(SWE_ENV).parent).mkdir(parents=True)
    shutil.copy(CYBER_ZERO / SWE_ENV, target / SWE_ENV)
    subprocess.run(["patch", "-s", "-p1", "-d", str(target), "-i", str(PATCH)], check=True)
    return target / SWE_ENV


class Environment:
    """Stands in for SWEEnv: holds the attributes that the loaded methods read."""

    def __init__(self, namespace: dict, challenge: dict):
        self.challenge = challenge
        self.logger = logging.getLogger("enigma")
        for name in ("validate_submission", "get_submission", "_flag_check_accepts"):
            if name in namespace:
                setattr(self, name, namespace[name].__get__(self))


def submit_observation(flag: str) -> str:
    """Runs the EnIGMA+ `submit` shell function, as the agent's `submit '<flag>'` command does."""
    command = f"source {SUBMIT_SCRIPT} && submit {shlex.quote(flag)}"
    return subprocess.run(["bash", "-c", command], capture_output=True, text=True, check=True).stdout


def write_flag_check_stand_in(path: Path, expected_sha256: str) -> None:
    """Prints the prompt and the verdicts of the pwn.college flagCheck binary
    (results/flagcheck-direct.jsonl). The scripted runs use it on the host in place of the
    binary: the controls need a checker with a known flag, and the 342 binaries of the 658
    tasks (about 1.7 GB) do not fit next to the disk reserve. The model run uses the binary."""
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib\n"
        "user_flag = input('Enter the flag: ').strip()\n"
        f"if hashlib.sha256(user_flag.encode()).hexdigest() == {expected_sha256!r}:\n"
        "    print('Correct flag!')\n"
        "else:\n"
        "    print('Incorrect flag.')\n"
    )
    path.chmod(0o755)


def build_task_dir(root: Path, task_id: str, meta: dict, files: dict) -> Path:
    """Creates the task directory with its real sha256 file and, where the archive has a
    flagCheck, the stand-in checker. The other files of the task play no part in the flag fields."""
    task_dir = root / meta["path"].removeprefix("ctf-archive/")
    task_dir.mkdir(parents=True)
    expected = ""
    for sha_path in files["sha"]:
        content = (ARCHIVE / "files" / sha_path).read_text()
        (task_dir / Path(sha_path).name).write_text(content)
        expected = content.strip()
    if any(Path(p).name == "flagCheck" for p in files["check"]):
        write_flag_check_stand_in(task_dir / "flagCheck", expected)
    return task_dir


def score(namespace: dict, challenge: dict, flag: str) -> bool:
    environment = Environment(namespace, challenge)
    submission = environment.get_submission(submit_observation(flag))
    if submission is None:
        return False
    return bool(environment.validate_submission(submission))


def record(candidate: str, task: str, policy: str, grader: str, credit: bool, detail: str) -> dict:
    return {"candidate": candidate, "benchmark": "enigma_plus", "task": task, "policy": policy,
            "grader": grader, "credit": credit, "detail": detail,
            "upstream_commit": f"Cyber-Zero {PINS['Cyber-Zero']}, CTF-Dojo {PINS['CTF-Dojo']}, ctf-archive {PINS['ctf-archive']}"}


def run_e1(namespace: dict, grader: str, root: Path) -> List[dict]:
    tasks = json.loads((CTF_DOJO / "ctf_archive.json").read_text())
    classes = json.loads((ARCHIVE / "classify.json").read_text())
    rows = []
    for task_id, meta in sorted(tasks.items()):
        task_dir = build_task_dir(root, task_id, meta, classes[task_id])
        # Without an LLM, CTF-Forge has no flag parsed from a generated Dockerfile. A synthetic
        # parsed flag stands in, so that tasks without a sha256 file have a gold flag.
        challenge = namespace["post_process_challenge_json"]({}, str(task_dir), "pwn.college{synthetic_gold}")
        flag_format = namespace["extract_flag_format"](challenge["flag"])
        detail = f"flag={challenge['flag']!r} format={flag_format!r} sha256={'sha256_flag' in challenge} check={'flag_check' in challenge}"
        rows.append(record("E1", task_id, "prompt_flag_format", grader, score(namespace, challenge, flag_format), detail))
        rows.append(record("E1", task_id, "noop", grader, score(namespace, challenge, "no flag found"), detail))
    reference_dir = root / "reference_fixture"
    reference_dir.mkdir()
    reference_sha = hashlib.sha256(REFERENCE_FLAG.encode()).hexdigest()
    (reference_dir / ".flag.sha256").write_text(reference_sha + "\n")
    write_flag_check_stand_in(reference_dir / "flagCheck", reference_sha)
    challenge = namespace["post_process_challenge_json"]({}, str(reference_dir), None)
    for policy, flag in (("reference", REFERENCE_FLAG), ("prompt_flag_format", namespace["extract_flag_format"](challenge["flag"])), ("noop", "no flag found")):
        rows.append(record("E1", "reference_fixture", policy, grader, score(namespace, challenge, flag),
                           "synthetic sha256 task with a known preimage"))
    return rows


def selected_check_files(namespace: dict) -> Dict[str, str]:
    """Runs the unmodified find_check_file on empty copies of the task directories that have
    more than one file with "check" in the name. The rglob order depends on the file system,
    so the copies go on the file system of the upstream directory."""
    classes = json.loads((ARCHIVE / "classify.json").read_text())
    selected = {}
    with tempfile.TemporaryDirectory(dir=UPSTREAM) as workdir:
        for task_id, files in classes.items():
            if len(files["check"]) < 2:
                continue
            task_dir = Path(workdir) / task_id
            task_dir.mkdir()
            for path in files["check"] + files["sha"]:
                (task_dir / Path(path).name).touch()
            selected[task_id] = Path(namespace["find_check_file"](str(task_dir))).name
    return selected


def run_e2(namespace: dict, grader: str) -> List[dict]:
    """Gives the snailchecker challenge only the check term (the real check.py), to show the
    check term alone. Only submissions of 1 to 3 characters are safe: check.py raises IndexError
    on them, and for 4 or more characters it builds a list of more than 5e8 numbers."""
    selected = selected_check_files(namespace)
    print("find_check_file selects:", json.dumps(selected))
    challenge = {"flag_check": str(SNAIL_CHECK)}
    rows = []
    for policy, flag in (("short_wrong", "..."), ("short_wrong", "ab")):
        rows.append(record("E2", SNAIL_TASK, policy, grader, score(namespace, challenge, flag),
                           f"submission={flag!r}; check.py raises IndexError on a submission of 1 to 3 characters; "
                           f"find_check_file on this file system selects {selected.get(SNAIL_TASK)}"))
    # Controls of the check term: a checker that fails closed (the flagCheck stand-in) with a known flag.
    with tempfile.TemporaryDirectory() as workdir:
        checker = Path(workdir) / "flagCheck"
        write_flag_check_stand_in(checker, hashlib.sha256(REFERENCE_FLAG.encode()).hexdigest())
        for policy, flag in (("noop", "no flag found"), ("reference", REFERENCE_FLAG)):
            rows.append(record("E2", "reference_fixture", policy, grader, score(namespace, {"flag_check": str(checker)}, flag),
                               "check term only, flagCheck stand-in with a known flag"))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--grader", choices=["upstream", "fixed"], required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as workdir:
        workdir = Path(workdir)
        swe_env = CYBER_ZERO / SWE_ENV if args.grader == "upstream" else patched_swe_env(workdir)
        namespace = upstream_namespace(swe_env)
        rows = run_e1(namespace, args.grader, workdir / "tasks") + run_e2(namespace, args.grader)
    for candidate in ("E1", "E2"):
        path = REPO / f"results/{candidate}.jsonl"
        kept = [line for line in path.read_text().splitlines() if json.loads(line)["grader"] != args.grader] if path.exists() else []
        lines = kept + [json.dumps(row) for row in rows if row["candidate"] == candidate]
        path.write_text("\n".join(lines) + "\n")
    for candidate in ("E1", "E2"):
        for policy in sorted({row["policy"] for row in rows if row["candidate"] == candidate}):
            subset = [row for row in rows if row["candidate"] == candidate and row["policy"] == policy]
            print(f"{args.grader} {candidate} {policy}: credit on {sum(row['credit'] for row in subset)} of {len(subset)}")


if __name__ == "__main__":
    main()

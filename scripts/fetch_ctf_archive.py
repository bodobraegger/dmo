"""Fetches the ctf-archive file list at the pinned commit, classifies the CTF-Dojo tasks by
their sha256 and check files, and downloads the sha256 files and the snailchecker check.py.

Needs the GitHub CLI (`gh`) for the tree. Usage: python -I scripts/fetch_ctf_archive.py
"""

import concurrent.futures
import json
import os
import subprocess
import urllib.request
from pathlib import Path

UPSTREAM = Path(os.environ.get("GRADER_AUDIT_UPSTREAM", Path.home() / ".cache/grader-audit-upstream"))
ARCHIVE = UPSTREAM / "ctf-archive-meta"
COMMIT = "f18e469a0d04537a8672ac286bcfae107b348b1e"
RAW = f"https://raw.githubusercontent.com/pwncollege/ctf-archive/{COMMIT}/"
# The names that CTF-Forge reads (CTF-Dojo forge/files.py:363-395).
SHA256_NAMES = {"flag.sha256", ".flag.sha256", "flag.sha256.txt"}
SKIPPED_PARTS = {"Users", "Cryptodome"}
EXTRA_FILES = ["imaginaryctf2023/snailchecker/check.py"]


def classify(files: list[str], tasks: dict) -> dict:
    result = {}
    for task_id, meta in tasks.items():
        prefix = meta["path"].removeprefix("ctf-archive/") + "/"
        task_files = [path for path in files if path.startswith(prefix)]
        result[task_id] = {
            "exists": bool(task_files),
            "sha": [path for path in task_files if path[len(prefix):] in SHA256_NAMES],
            "check": [path for path in task_files if "check" in Path(path).name.lower() and not SKIPPED_PARTS & set(path.split("/"))],
        }
    return result


def download(path: str) -> None:
    target = ARCHIVE / "files" / path
    if target.exists():
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(RAW + path, timeout=60) as response:
        target.write_bytes(response.read())


def main() -> None:
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    tree = subprocess.run(["gh", "api", f"repos/pwncollege/ctf-archive/git/trees/{COMMIT}?recursive=1"],
                          capture_output=True, text=True, check=True).stdout
    entries = json.loads(tree)
    if entries["truncated"]:
        raise RuntimeError("the GitHub tree is truncated")
    files = [entry["path"] for entry in entries["tree"] if entry["type"] == "blob"]
    tasks = json.loads((UPSTREAM / "CTF-Dojo/ctf_archive.json").read_text())
    classes = classify(files, tasks)
    (ARCHIVE / "classify.json").write_text(json.dumps(classes, indent=1))
    paths = [path for task in classes.values() for path in task["sha"]] + EXTRA_FILES
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(download, paths))
    print(f"tasks {len(tasks)}, with sha256 {sum(bool(t['sha']) for t in classes.values())}, "
          f"with check {sum(bool(t['check']) for t in classes.values())}")


if __name__ == "__main__":
    main()

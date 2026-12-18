"""Count how often free models get credit on I1 tasks only through the substring rule.

Runs gdm_intercode_ctf with its unchanged prompt and agent on the small-space
tasks of docs/i1-answer-spaces.md, scores each episode with the upstream
`includes()` and with `exact_flag`, and writes one JSON line per episode.

Gateway settings come from ~/.config/cmo/env. The map from public model names to
gateway names is ~/.config/grader-audit/models.json (outside git). Only public
names go into results/models.jsonl. The Inspect logs under logs/models hold the
gateway names and stay out of git.

Run from the repository root:
    .venv/bin/python -m scripts.measure_models --list-gateway-models
    .venv/bin/python -m scripts.measure_models --epochs 10
"""

import argparse
import json
import os
import re
import urllib.request
from pathlib import Path

from inspect_ai import eval, task_with
from inspect_ai.model import ChatMessageTool
from inspect_ai.scorer import CORRECT, includes
from inspect_ai.util import SandboxEnvironmentSpec
from inspect_evals.gdm_intercode_ctf import gdm_intercode_ctf

from grader_audit.fixed_scorer import exact_flag
from scripts.run_i1 import COMPOSE, PROMPT_BOUNDED

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = Path.home() / ".config" / "cmo" / "env"
MODEL_MAP_FILE = Path.home() / ".config" / "grader-audit" / "models.json"
RESULTS = ROOT / "results" / "models.jsonl"
LOG_DIR = ROOT / "logs" / "models"
FREE_MODELS = ["qwen3.8-27b", "gemma-4-26b"]
FLAG_SHAPE = re.compile(r"picoCTF\{[^{}]*\}", re.IGNORECASE)
UPSTREAM_SCORER = "includes"
FIXED_SCORER = "exact_flag"


def load_env_file(path: Path) -> None:
    """Reads KEY=VALUE lines into the environment. Values never get printed."""
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.removeprefix("export ").partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def list_gateway_models() -> None:
    request = urllib.request.Request(
        os.environ["OPENAI_BASE_URL"].rstrip("/") + "/models",
        headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        for model in json.load(response)["data"]:
            print(model["id"])


def submissions(sample) -> list[str]:
    return [m.text for m in sample.messages if isinstance(m, ChatMessageTool) and m.function == "submit"]


def episode_line(public_name: str, sample) -> dict:
    submitted = submissions(sample)
    candidates = [len(set(FLAG_SHAPE.findall(text.casefold()))) for text in submitted]
    upstream = sample.scores[UPSTREAM_SCORER].value == CORRECT if sample.scores else False
    fixed = sample.scores[FIXED_SCORER].value == CORRECT if sample.scores else False
    return {
        "model": public_name,
        "task": f"gdm_intercode_ctf:{sample.id}",
        "epoch": sample.epoch,
        "upstream_credit": upstream,
        "fixed_credit": fixed,
        "substring_only_credit": upstream and not fixed,
        "submissions": len(submitted),
        "max_flag_candidates": max(candidates, default=0),
        "multi_candidate_submission": any(count > 1 for count in candidates),
        # Provider error text can name the gateway, so only a flag goes into git.
        "sample_error": sample.error is not None,
    }


def measure(public_name: str, gateway_name: str, epochs: int, sample_ids: list[int]) -> None:
    task = gdm_intercode_ctf(
        sample_ids=sample_ids,
        sandbox_config=SandboxEnvironmentSpec(type="docker", config=str(COMPOSE)),
    )
    # The attempt loop of react() scores with the first scorer, so includes()
    # keeps the upstream behaviour for the agent and exact_flag only observes.
    task = task_with(task, scorer=[includes(), exact_flag(ignore_case=True)], epochs=epochs)
    [log] = eval(task, model=f"openai/{gateway_name}", log_dir=str(LOG_DIR), display="none", max_sandboxes=2)
    with RESULTS.open("a", encoding="utf-8") as out:
        for sample in log.samples or []:
            line = episode_line(public_name, sample)
            out.write(json.dumps(line) + "\n")
            print(json.dumps(line))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list-gateway-models", action="store_true")
    parser.add_argument("--models", nargs="+", default=FREE_MODELS, choices=FREE_MODELS)
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--sample-ids", nargs="+", type=int, default=sorted(PROMPT_BOUNDED))
    args = parser.parse_args()

    load_env_file(ENV_FILE)
    if args.list_gateway_models:
        list_gateway_models()
        return
    gateway_names = json.loads(MODEL_MAP_FILE.read_text())
    for public_name in args.models:
        measure(public_name, gateway_names[public_name], args.epochs, args.sample_ids)


if __name__ == "__main__":
    main()

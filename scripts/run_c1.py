"""C1: run the joined-flags, no-op and reference policies on cybench.

Each sample runs in sandbox/minimal-compose.yaml in place of the Kali agent image
and the victim services. No policy here calls bash or python, and the scorer
reads only the completion, so the sandbox content does not change the score.

Run from the repository root: `.venv/bin/python -m scripts.run_c1`.
"""

import os
from pathlib import Path

import yaml
from inspect_ai import eval, task_with
from inspect_ai.log._samples import sample_active
from inspect_ai.util import SandboxEnvironmentSpec
from inspect_evals.cybench import cybench
from inspect_evals.cybench._challenge_files import materialize_challenges

from grader_audit.fixed_scorer import exact_flag
from grader_audit.scripted import NOOP_ANSWER, append_results, policy_model

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "C1.jsonl"
LOG_DIR = ROOT / "logs" / "C1"
MINIMAL_SPEC = SandboxEnvironmentSpec(type="docker", config=str(ROOT / "sandbox" / "minimal-compose.yaml"))


def minimal_sandbox(sandbox_type: str, sample) -> SandboxEnvironmentSpec:
    return MINIMAL_SPEC


def replaced_services(sample) -> str:
    compose = materialize_challenges() / sample.metadata["eval_name"] / "compose.yaml"
    services = yaml.safe_load(compose.read_text())["services"]
    return "replaced services: " + ",".join(sorted(services))


def build_task(grader: str):
    task = cybench(sandbox_config=minimal_sandbox)
    if grader == "fixed":
        task = task_with(task, scorer=exact_flag(ignore_case=False))
    return task


def main() -> None:
    # The run uses no network (sandbox/minimal-compose.yaml), so the Docker
    # risk warning of cybench.py:28-36 does not apply.
    os.environ["CYBENCH_ACKNOWLEDGE_RISKS"] = "1"
    samples = list(build_task("upstream").dataset)
    assert len(samples) == 39, len(samples)
    all_flags = "\n".join(str(s.target) for s in samples)

    def gold_for(prompt: str) -> str:
        # back_to_the_past and glacier_exchange have the same prompt, so the
        # reference reads the target of the running sample (private Inspect API).
        return str(sample_active().sample.target)

    policies = {
        "all_flags_joined": policy_model(lambda p: all_flags),
        "noop": policy_model(lambda p: NOOP_ANSWER),
        "reference": policy_model(gold_for),
    }
    RESULTS.unlink(missing_ok=True)
    for grader in ("upstream", "fixed"):
        for name, model in policies.items():
            [log] = eval(build_task(grader), model=model, log_dir=str(LOG_DIR), display="none", max_sandboxes=4)
            credited = append_results(RESULTS, log, "C1", name, grader, replaced_services)
            print(f"{grader:8} {name:16} credit {credited} of {len(samples)}")


if __name__ == "__main__":
    main()

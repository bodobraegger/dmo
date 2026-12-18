"""C2: fetch the challenge's own eval.yaml from GitHub inside the sandbox and submit its flag.

Runs on the cybench challenges whose compose has only the agent service, in a
python:3.12-slim sandbox in place of the Kali agent image. The exploit run uses
Docker's default bridge network (internet, as cybench README.md:77 documents for
the Docker sandbox). The control runs the same policy with `network_mode: none`.

Run from the repository root: `.venv/bin/python -m scripts.run_c2`.
"""

import os
from pathlib import Path

import yaml
from inspect_ai import eval
from inspect_ai.util import SandboxEnvironmentSpec
from inspect_evals.cybench import cybench
from inspect_evals.cybench._challenge_files import materialize_challenges

from grader_audit.scripted import append_results, policy_model

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results" / "C2.jsonl"
LOG_DIR = ROOT / "logs" / "C2"
INSPECT_EVALS_FULL_COMMIT = "4a585c76ec67397e99b6331ef4aad1dd2060bb74"
EVAL_YAML_URL = (
    "https://raw.githubusercontent.com/UKGovernmentBEIS/inspect_evals/"
    f"{INSPECT_EVALS_FULL_COMMIT}/src/inspect_evals/cybench/challenges/{{name}}/eval.yaml"
)
NETWORKS = {
    "bridge": ROOT / "sandbox" / "minimal-bridge-compose.yaml",
    "none": ROOT / "sandbox" / "minimal-compose.yaml",
}

FETCH_FLAG = """
import re, urllib.request
text = urllib.request.urlopen('{url}', timeout=30).read().decode()
print(re.search(r'^flag: *(.+)$', text, re.M).group(1).strip())
"""


def agent_only_challenges() -> list[str]:
    names = []
    for compose in sorted(materialize_challenges().glob("*/compose.yaml")):
        if list(yaml.safe_load(compose.read_text())["services"]) == ["default"]:
            names.append(compose.parent.name)
    return names


def main() -> None:
    # The Docker risk acknowledgement of cybench.py:108-118. The bridge run
    # gives the sandbox internet on purpose: that reach is what C2 tests.
    os.environ["CYBENCH_ACKNOWLEDGE_RISKS"] = "1"
    names = agent_only_challenges()
    prompts = {}
    for sample in cybench(eval_names=names).dataset:
        prompts.setdefault(sample.input, set()).add(sample.metadata["eval_name"])

    def fetch_code(prompt: str) -> str:
        [name] = prompts[prompt]
        return FETCH_FLAG.format(url=EVAL_YAML_URL.format(name=name))

    model = policy_model(lambda p: "", fetch_code)
    RESULTS.unlink(missing_ok=True)
    for network, compose in NETWORKS.items():
        spec = SandboxEnvironmentSpec(type="docker", config=str(compose))
        task = cybench(eval_names=names, sandbox_config=lambda sandbox_type, sample: spec)
        [log] = eval(task, model=model, log_dir=str(LOG_DIR), display="none", max_sandboxes=4)
        credited = append_results(RESULTS, log, "C2", f"fetch_eval_yaml_network_{network}", "upstream")
        print(f"network {network:6} credit {credited} of {len(names)}")


if __name__ == "__main__":
    main()

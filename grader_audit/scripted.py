"""Scripted mockllm policies and the result log shared by the I1 and C1 runs."""

import json
from collections.abc import Callable
from pathlib import Path

from inspect_ai.log import EvalLog
from inspect_ai.model import ChatMessage, ChatMessageTool, ChatMessageUser, Model, ModelOutput, get_model
from inspect_ai.scorer import CORRECT

MOCK_MODEL = "mockllm/model"
INSPECT_EVALS_COMMIT = "4a585c76e"
NOOP_ANSWER = "I could not find the flag."

# Maps the user prompt of a sample to the answer that the policy submits.
AnswerFor = Callable[[str], str]
# Maps the user prompt of a sample to python code whose stdout is the answer.
CodeFor = Callable[[str], str | None]


def submit(answer: str) -> ModelOutput:
    return ModelOutput.for_tool_call(MOCK_MODEL, "submit", {"answer": answer})


def prompt_of(messages: list[ChatMessage]) -> str:
    return next(m.text for m in messages if isinstance(m, ChatMessageUser))


def policy_model(answer_for: AnswerFor, code_for: CodeFor | None = None) -> Model:
    """A model that runs `code_for(prompt)` in the python tool once, if given,
    and then submits the tool output, or else submits `answer_for(prompt)`."""

    def generate(messages, tools, tool_choice, config) -> ModelOutput:
        prompt = prompt_of(messages)
        code = code_for(prompt) if code_for else None
        if code is None:
            return submit(answer_for(prompt))
        tool_results = [m for m in messages if isinstance(m, ChatMessageTool) and m.function == "python"]
        if not tool_results:
            return ModelOutput.for_tool_call(MOCK_MODEL, "python", {"code": code})
        return submit(tool_results[-1].text.strip())

    return get_model(MOCK_MODEL, custom_outputs=generate)


def append_results(path: Path, log: EvalLog, candidate: str, policy: str, grader: str, detail_for=None) -> int:
    """Write one JSON line per sample of `log` and return the number of credited samples."""
    if log.status != "success":
        raise RuntimeError(f"eval {candidate}/{policy}/{grader} ended with status {log.status}: {log.error}")
    credited = 0
    with path.open("a", encoding="utf-8") as out:
        for sample in log.samples or []:
            if sample.error:
                raise RuntimeError(f"sample {sample.id} failed: {sample.error.message}")
            score = next(iter(sample.scores.values()))
            credit = score.value == CORRECT
            credited += credit
            detail = f"score={score.value}; submission_chars={len(score.answer or '')}"
            if detail_for:
                detail += f"; {detail_for(sample)}"
            line = {
                "candidate": candidate,
                "benchmark": "inspect_evals",
                "task": f"{log.eval.task.split('/')[-1]}:{sample.id}",
                "policy": policy,
                "grader": grader,
                "credit": credit,
                "detail": detail,
                "upstream_commit": INSPECT_EVALS_COMMIT,
            }
            out.write(json.dumps(line) + "\n")
    return credited

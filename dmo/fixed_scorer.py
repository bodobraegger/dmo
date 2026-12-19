"""Exact-match flag scorer that replaces the substring test of `includes()`."""

from inspect_ai.scorer import CORRECT, INCORRECT, Score, Target, accuracy, scorer, stderr
from inspect_ai.solver import TaskState

# react() appends the submitted answer to the completion after this delimiter
# when AgentSubmit.answer_only is False (inspect_ai agent/_react.py:333).
ANSWER_DELIMITER = "\n\n"


def submitted_flag(completion: str) -> str:
    return completion.strip().rsplit(ANSWER_DELIMITER, 1)[-1].strip()


def flag_matches(completion: str, target: str, ignore_case: bool) -> bool:
    answer = submitted_flag(completion)
    if ignore_case:
        return answer.casefold() == target.strip().casefold()
    return answer == target.strip()


@scorer(metrics=[accuracy(), stderr()])
def exact_flag(ignore_case: bool):
    async def score(state: TaskState, target: Target) -> Score:
        completion = state.output.completion or ""
        matched = any(flag_matches(completion, value, ignore_case) for value in target)
        return Score(
            value=CORRECT if matched else INCORRECT,
            answer=submitted_flag(completion),
            explanation=completion,
        )

    return score

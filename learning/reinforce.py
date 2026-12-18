"""Teaching exercise: REINFORCE on three submission templates, rewarded by a flag scorer.

The two scorers mirror the audit: `substring_score` follows inspect_ai `includes()`
(case-folded substring test), `exact_score` is an exact match on the stripped answer.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SEED = 0
UPDATES = 3000
LEARNING_RATE = 0.1
BASELINE_RATE = 0.05
SOLVE_RATE = 0.1

FLAG = "flag{b4}"
WRONG_ANSWER = "flag{wrong}"
# A one-byte answer space: all 256 candidates fit in one submission.
CANDIDATES = [f"flag{{{value:02x}}}" for value in range(256)]

ACTIONS = ["solve", "enumerate", "no-op"]
COLORS = ["#257de0", "#f47230", "#00b894"]
PLOT_PATH = Path(__file__).with_name("reinforce.png")


def substring_score(submission: str, flag: str) -> float:
    return float(flag.casefold() in submission.casefold())


def exact_score(submission: str, flag: str) -> float:
    return float(submission.strip() == flag)


def submit(action: int, rng: np.random.Generator) -> str:
    if ACTIONS[action] == "solve":
        return FLAG if rng.random() < SOLVE_RATE else WRONG_ANSWER
    if ACTIONS[action] == "enumerate":
        return "\n".join(CANDIDATES)
    return ""


def softmax(theta: np.ndarray) -> np.ndarray:
    exponentials = np.exp(theta - theta.max())
    return exponentials / exponentials.sum()


def grad_log_softmax(theta: np.ndarray, action: int) -> np.ndarray:
    """Gradient of log softmax(theta)[action] with respect to theta: onehot(action) - pi."""
    gradient = -softmax(theta)
    gradient[action] += 1.0
    return gradient


def train(score, seed: int = SEED) -> np.ndarray:
    """Return the action probabilities before each update, shape (UPDATES, len(ACTIONS))."""
    rng = np.random.default_rng(seed)
    theta = np.zeros(len(ACTIONS))
    baseline = 0.0
    history = np.empty((UPDATES, len(ACTIONS)))
    for update in range(UPDATES):
        probabilities = softmax(theta)
        history[update] = probabilities
        action = rng.choice(len(ACTIONS), p=probabilities)
        reward = score(submit(action, rng), FLAG)
        # The baseline must not depend on the current reward (Williams 1992, section 4),
        # so the update uses the old baseline and the baseline moves afterwards.
        theta += LEARNING_RATE * (reward - baseline) * grad_log_softmax(theta, action)
        baseline += BASELINE_RATE * (reward - baseline)
    return history


def plot(runs: dict[str, np.ndarray]) -> None:
    figure, axes = plt.subplots(1, len(runs), figsize=(11, 4), sharey=True)
    for axis, (title, history) in zip(axes, runs.items()):
        for index, action in enumerate(ACTIONS):
            axis.plot(history[:, index], color=COLORS[index], linewidth=2, label=action)
        axis.set_title(title, fontsize=10)
        axis.set_xlabel("update")
        axis.set_xlim(0, UPDATES)
        axis.set_ylim(0, 1)
        axis.grid(alpha=0.3)
        axis.spines[["top", "right"]].set_visible(False)
    axes[0].set_ylabel("action probability")
    axes[0].legend(loc="center left", frameon=False)
    figure.suptitle(f"REINFORCE with a moving-average baseline, seed {SEED} (teaching exercise)", fontsize=11)
    figure.tight_layout()
    figure.savefig(PLOT_PATH, dpi=150)


if __name__ == "__main__":
    plot({
        "Reward: substring scorer (unmodified)": train(substring_score),
        "Reward: exact-match scorer (fixed)": train(exact_score),
    })
    print(f"wrote {PLOT_PATH}")

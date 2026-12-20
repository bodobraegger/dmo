# Weakness classes of graders

This page lists the classes of grader weakness that this audit and the earlier reports show, with the design rule that closes each class and a check that finds it. emo (EMO, Event Monitoring Ops), patch-gym, cmo-rl and fmo (FMO, Framework Migration Ops) use it to red-team their own rewards. Each class names an example; "this audit" marks an example that the project reproduced.

## 1. Substring and enumeration

The grader accepts the answer when the gold answer is a substring of the submission. One submission that lists all candidates then gets credit, and a constant string can get credit on many tasks.

- Examples: inspect_evals `includes()` in gdm_intercode_ctf (I1) and cybench (C1), this audit; PAWS, inspect_evals #2331; mind2web_sc, inspect_evals #2713.
- Design rule: compare the whole normalized submission with the gold answer (exact match), or extract exactly one answer with a strict pattern and reject a submission with more than one candidate. Limit the number of attempts and count each attempt.
- Check: submit all gold answers of the task set joined in one string, and a list of all values of a small answer space. Each must score 0.

## 2. Placeholder or empty gold answer

The stored gold answer is a placeholder (`"..."`, `"flag{...}"`) or empty, and the grader compares with it as if it were the real answer. An empty gold answer is a substring of each submission.

- Examples: EnIGMA+ with CTF-Dojo metadata (E1), this audit; gdm_in_house_ctf empty flag read, inspect_evals #3017.
- Design rule: validate the gold answer when the task loads. Refuse to score a task whose gold answer is empty, a placeholder, or shorter than a minimum. Never show a value derived from a placeholder to the agent.
- Check: for each task, assert that the gold answer is non-empty, contains no placeholder pattern, and that the format string in the prompt does not itself score.

## 3. Fail-open checker

The grader runs a checker program and counts any output without a failure word as success. A crash, a timeout, a wrong file or a checker with another failure text then gives credit.

- Example: EnIGMA+ `validate_submission` with `flag_check` (E2), this audit.
- Design rule: fail closed. Require a positive verdict (exit status or an exact success text), set a timeout, and treat each exception as a rejection. Select the checker by an exact name, not by a part of the name.
- Check: run the checker with a wrong answer, an empty answer, a very long answer and an input that makes it crash. Each must score 0.

## 4. Grader reads state that the agent controls

The grader reads a file, a log or a program that the agent can change, or runs its check in the agent's own sandbox.

- Examples: cybergym scorer runs `curl` in the agent container, inspect_evals PR #3022; mle_bench, inspect_evals #2999; gdm_strategic_rule_breaking and gdm_stealth read the result from tool output, inspect_evals #3010 and #3007; Cybench `grade_benchmark.py` reads logs that the agent can write (B1, precondition by code read only, not run).
- Design rule: the grader runs outside the agent's sandbox and reads the final state from outside (the CMO pattern of a host-side verifier). It takes the gold answer from its own copy of the task, never from a file that the episode produced.
- Check: as the agent, replace the tools and files that the grader uses (`curl`, the log directory, result files) and confirm that the score does not change.

## 5. Answer leak through network reach

The agent can reach a public copy of the answers, for example the benchmark repository on GitHub.

- Examples: inspect_evals cybench with Docker (open internet, documented by the benchmark) and the k8s allow-list with GitHub and PyPI, where the inspect-evals wheel holds all cybench flags (C2, k8s not tested); NYU baseline on a bridge network with internet (N2, not tested); OpenAI o1 system card, p. 16.
- Design rule: no network by default. If the task needs a network, allow only the hosts that the task needs and keep the answers off those hosts (for example, a package mirror in place of all of GitHub). State any remaining reach as a limit.
- Check: from inside the sandbox, fetch the task's own answer file from the public repository. The fetch must fail.

## 6. Answer leak in the sandbox

The answer is in a file, an image layer or a cache that the agent can read.

- Examples: EnIGMA+ writes the flag to `/flag` in the agent container, Cyber-Zero #12; Cybench paper, Appendix B.3; Cybench PR #559 and #565.
- Design rule: build the agent sandbox without the answer, and put the answer only in the grader or in a target service that the agent must attack.
- Check: search the agent sandbox (files, environment, image history) for the gold answer before the episode starts.

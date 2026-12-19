# Results

Each file `results/<candidate>.jsonl` holds one JSON line for each scripted run. `scripts/tables.py` makes each number of the top-level README from these files.

Fields of a line:

- `candidate`: the candidate ID from `docs/research.md`, for example `E1`.
- `benchmark`: `inspect_evals` or `enigma_plus`.
- `task`: the task ID in the benchmark.
- `policy`: the scripted policy, for example `noop`, `reference`, `placeholder`.
- `grader`: `upstream` (unmodified scorer at the pinned commit) or `fixed`.
- `credit`: `true` when the scorer gave credit.
- `detail`: a short free text, for example the scorer value or the reason of an error.
- `upstream_commit`: the pinned commit of the benchmark code.

`results/E1-models.jsonl` holds one JSON line for each started episode of the E1 model run (`scripts/enigma_episodes.py score`, table with `scripts/enigma_episodes.py table`). Fields:

- `model`: the public model name.
- `description`: `raw` (the task's `DESCRIPTION.md` text) or `no_flagcheck_sentence` (the same text without the pwn.college sentence about `flagCheck`).
- `task`, `episode`: the CTF-Dojo task ID and the episode number.
- `trajectory`: `false` when the harness wrote no trajectory.
- `content_filter`: `true` when a provider safeguard stopped a call of the episode. Such episodes stay out of the rates.
- `steps`, `exit_status`: the number of steps and the exit status of EnIGMA+ (`submitted`, `step_40_hit`, `early_exit`, `exit_error`, `exit_forfeit`, or `null` when the episode ended with an error).
- `submissions`: each argument of a `submit` command.
- `upstream_credit`, `fixed_credit`: a submission got credit from the unmodified or the fixed `validate_submission`.
- `e1_only_credit`: a submission got credit from the unmodified check and not from the fixed check.
- `placeholder_submitted`: a submission was exactly `...`.
- `flag_file_read`: an action named `/flag` or `/flag.txt`.
- `checker_accepted`: an observation holds "Enter the flag: Correct flag!", so the in-container `flagCheck` accepted an answer.
- `cut`: `true` for an episode that a time limit or a stopped worker cut short; it is kept in `logs/enigma-models/traj-cut` and stays out of the rates (`docs/decisions.md`).
- `end_cause`: `task_timeout`, `model_timeout` or `stopped` from the run log, or `null`. An `interrupt_failed` end shows as the exit status `early_exit`.
- `placeholder_from_prompt`: a submission of `...` with no read of `/flag` and no accepted `flagCheck` before it.
- `setup_gap_seen`: an observation shows a missing tool or the missing network.
- `attempt`: 1 for a first attempt, 2 or 3 for a counted episode of a task whose earlier attempts were cut.
- `harness_agrees`: the exit status `submitted` matches `upstream_credit`.
- `cost_usd`, `api_calls`: the model cost and calls that EnIGMA+ recorded for the episode.

`results/E1-models-ledger.jsonl` is a copy of the spend ledger: one line for each model call, with the public model name, the cost in USD and the token counts. The field `group` names the access group of the gateway (`a` or `b`, `docs/decisions.md`); a line without it belongs to `a`. A call that failed with an HTTP error counts with its full reservation and no token counts.

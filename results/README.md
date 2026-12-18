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

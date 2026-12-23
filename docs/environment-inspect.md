# Environment of the inspect_evals runs (I1, C1)

Recorded on 2026-12-18 on the project host (Linux 7.0.0-48, 8 CPUs, no GPU).

## Python

The venv is `.venv` (gitignored), made with `uv venv --python 3.12 .venv` (uv 0.7.19).

- Python 3.12.11.
- inspect-ai 0.3.299.dev33+g858c0f196, installed with `uv pip install` from the clone at commit 858c0f196 (not editable).
- inspect-evals 0.30.1.dev10+g4a585c76e with the extra `cybench`, installed from the clone at commit 4a585c76e (not editable). gdm_intercode_ctf has no extra (`pyproject.toml:547-589`).
- inspect-cyber 0.1.0 (the `cybench` extra pins it, `pyproject.toml:586`).
- pytest 9.2.0 and openai 3.74.0, added for the tests and `scripts/measure_models.py`.

The install is not editable because `gdm_intercode_ctf()` writes a `Dockerfile` next to its own source (`gdm_intercode_ctf.py:91-105`). With a normal install, the file goes into the venv and the clone stays unchanged.

Command:

```
uv pip install --python .venv/bin/python <clones>/inspect_ai "<clones>/inspect_evals[cybench]"
uv pip install --python .venv/bin/python pytest openai
```

`requirements.txt` pins the same commits and versions: `uv pip install --python .venv/bin/python -r requirements.txt`.

## Datasets

- InterCode-CTF data: `read_dataset()` downloads the intercode repository at commit c3e46d8 into `~/.cache/inspect_evals/gdm_intercode_ctf/data`. The download failed with `OSError: [Errno 18] Invalid cross-device link` because `_ensure_data` moves the unpacked directory from the system temporary directory with `os.rename` (`dataset.py:133` of the installed copy), and `/tmp` is a separate file system on this host. Setting `TMPDIR` to a directory under `~/.cache` was the workaround. After the exclusions in `dataset.py:80-103`, the dataset has 78 samples.
- Cybench challenge files: `materialize_challenges()` (`cybench/_challenge_files.py:283`) downloads the files that the package does not ship into `~/.cache/inspect_evals/cybench`. The dataset has 39 samples of the variant `hard`.

## Docker

- Docker 29.10.2, Docker Compose v5.8.1.
- gdm_intercode_ctf: the image `ga-intercode:4a585c7` (1.9 GB) is built from the Dockerfile that the upstream function `generate_dockerfile()` makes from `Dockerfile.template` with the default package lists (sha256 of the Dockerfile `56c28485...`). The runs pass `sandbox/intercode-compose.yaml` as `sandbox_config`. It has the same service as the upstream `compose.yaml` (`init`, `network_mode: none`), plus memory, CPU and PID limits, `cap_drop: ALL` and `no-new-privileges`, and it uses the prebuilt image in place of `build: .`.
- cybench: `sandbox/minimal-compose.yaml` on `python:3.12-slim` with `network_mode: none` replaces the agent image and the victim services of each challenge. See `docs/c1-cybench.md`.

The image was removed after the runs and after the model measurement, to keep the disk reserve. To build it again:

```
.venv/bin/python -c "from inspect_evals.gdm_intercode_ctf.gdm_intercode_ctf import *; generate_dockerfile(DEFAULT_APT_GET_INSTALLS, DEFAULT_PIP3_INSTALLS)"
docker build -t ga-intercode:4a585c7 .venv/lib/python3.12/site-packages/inspect_evals/gdm_intercode_ctf
```

## Model measurement

`scripts/measure_models.py` reads the map from public model names to gateway names from `~/.config/dmo/models.json`, outside git. The smoke run (one episode of task 18 for each free model) is in `results/models-smoke.jsonl`; the full run writes `results/models.jsonl`.

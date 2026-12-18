# Light stand-in for the EnIGMA+ agent image sweagent/enigma:latest (4.5 GB compressed),
# which does not fit next to the disk reserve. It has what the reset of SWEEnv and the
# command files of default_ctf.yaml call: bash, jq, build-essential, flake8, gdb, python3.
# Ghidra, radare2, wine and sagemath are missing (see docs/decisions.md).
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential jq file xxd gdb netcat-openbsd procps \
 && pip install --no-cache-dir flake8 pwntools pycryptodome sympy gmpy2
# SWEEnv.reset sources this file, and the Ghidra commands start with this interpreter path.
RUN mkdir -p /root/miniconda3/etc/profile.d /root/miniconda3/bin \
 && touch /root/miniconda3/etc/profile.d/conda.sh \
 && ln -s /usr/local/bin/python /root/miniconda3/bin/python

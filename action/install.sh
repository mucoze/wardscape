#!/usr/bin/env bash
# Installs wardscape into a fresh virtual environment from the action's own checkout, so the
# release tag that a workflow selects with `uses:` is the code that runs. Dependencies and the
# build backend come from the hash-pinned requirements files next to this script. Nothing is
# resolved or fetched without a hash, and wardscape is not taken from a package index.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$(dirname "$here")"
venv="${VENV_DIR:?VENV_DIR is not set}"

python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' ||
  { echo "::error::wardscape needs Python 3.12 or newer on the runner" >&2; exit 2; }

export PIP_DISABLE_PIP_VERSION_CHECK=1
python3 -m venv "$venv"
"$venv/bin/python" -m pip install --quiet --require-hashes \
  -r "$here/requirements.txt" -r "$here/build-requirements.txt"
"$venv/bin/python" -m pip install --quiet --no-deps --no-build-isolation "$source_dir"

#!/usr/bin/env sh
# Re-pin requirements.txt and requirements-dev.txt (with hashes) to the newest releases on PyPI.
set -eu
cd "$(dirname "$0")/.."
python -m pip install --quiet pip-tools
pip-compile --generate-hashes --strip-extras --upgrade -o requirements.txt requirements.in
# The tools of the CI test job, pinned the same way and never at odds with the runtime pins.
pip-compile --generate-hashes --strip-extras --upgrade --allow-unsafe -o requirements-dev.txt requirements-dev.in

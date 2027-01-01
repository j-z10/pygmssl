#!/bin/sh
set -eu
python -m venv .venv
.venv/bin/python -m pip install -e ".[test,lint]"

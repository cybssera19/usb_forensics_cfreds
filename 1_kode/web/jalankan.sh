#!/bin/sh
cd "$(dirname "$0")" || exit 1
python3 -c "import flask" 2>/dev/null || python3 -m pip install --quiet Flask
exec python3 app.py "$@"

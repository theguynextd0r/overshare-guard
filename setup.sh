#!/usr/bin/env bash
# Run inside a Sprite.
#   bash setup.sh <box-connection-id>   your real, private agent
#   bash setup.sh demo                  public demo with made-up data
set -euo pipefail
cd "$(dirname "$0")"
DIR="$PWD"
[ $# -eq 1 ] || { echo "Usage: bash setup.sh <box-connection-id> | demo"; exit 1; }
PY="$(command -v python3)"
if [ "$1" = demo ]; then
  CMD=("$PY" "$DIR/app.py" serve --demo)
else
  mkdir -p data && chmod 700 data
  echo "http://sprite.internal/v1/gateway/box/$1" > data/gateway
  echo "Testing the Box connector with a real scan..."
  "$PY" app.py scan
  CMD=("$PY" "$DIR/app.py" serve)
fi
echo "Starting the web page..."
if ! sprite-env service register http --port 8080 --protocol http -- "${CMD[@]}"; then
  echo "Could not register the service. What this Sprite supports:"
  sprite-env --help || true
  exit 1
fi
sleep 2
curl -fsS http://localhost:8080/api/state >/dev/null && echo "DONE: the web page is running on port 8080."

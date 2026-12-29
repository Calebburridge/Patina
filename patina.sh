#!/bin/sh
# Finds Python 3.12 or later, then hands over to scripts/launch.py.
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for p in python3 python3.14 python3.13 python3.12; do
  if "$p" -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then
    exec "$p" "$dir/scripts/launch.py" "$@"
  fi
done
echo "Patina needs Python 3.12 or later. On Ubuntu 24.04 or later: sudo apt install -y python3 python3-venv" >&2
exit 1

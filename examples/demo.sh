#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
DEMO="$(mktemp -d)"
python3 "$ROOT/tools/make_fixture.py" "$DEMO/bin/app"
mkdir -p "$DEMO/lib"
touch "$DEMO/lib/libc.so.3"
PYTHONPATH="$ROOT/src" python3 -m qnx_image_audit audit "$DEMO" \
  --arch x86_64 --policy "$ROOT/examples/policy-x86_64.json"

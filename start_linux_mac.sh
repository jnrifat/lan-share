#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

if ! python3 -c "import qrcode, PIL, cryptography" >/dev/null 2>&1; then
  python3 -m pip install -r requirements.txt
fi

exec python3 lan_share.py

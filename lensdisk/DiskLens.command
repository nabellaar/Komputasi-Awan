#!/bin/bash
cd "$(dirname "$0")" || exit 1
echo "Menyalakan DiskLens di http://127.0.0.1:8765 ..."
(sleep 1 && open "http://127.0.0.1:8765") &
if [ -x ".venv/bin/python3" ]; then
  .venv/bin/python3 server.py
else
  python3 server.py
fi

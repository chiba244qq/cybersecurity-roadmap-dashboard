#!/usr/bin/env bash
set -e
python3 /usr/local/bin/cmd_watcher.py &
exec ttyd -W -p 7681 bash

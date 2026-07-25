#!/bin/bash
# SOC Risk Engine — cron wrapper
# Usage: crontab -e → */5 * * * * /path/to/run_scorer.sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOGFILE="$SCRIPT_DIR/scorer.log"

cd "$SCRIPT_DIR" || exit 1

echo "────────────────────────────────────" >> "$LOGFILE"
echo "RUN: $(date '+%Y-%m-%d %H:%M:%S')"  >> "$LOGFILE"

python3 soc_parser_scorer.py >> "$LOGFILE" 2>&1

echo "DONE: $(date '+%Y-%m-%d %H:%M:%S')" >> "$LOGFILE"

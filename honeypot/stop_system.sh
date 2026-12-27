#!/bin/bash

cd "$(dirname "$0")" || exit 1

if [ ! -f system.pid ]; then
    echo "No system PID file found."
    exit 1
fi

for pid in $(cat system.pid)
do
    if ps -p "$pid" -o args= | grep -Eq 'python.*(honeypot|detector|dashboard|auto_correlator)\.py'
    then
        if kill "$pid" 2>/dev/null; then
            echo "Stop signal sent to process: $pid"
        fi
    fi
done

rm -f system.pid

echo "System shutdown requested."

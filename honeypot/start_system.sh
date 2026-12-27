#!/bin/bash

cd "$(dirname "$0")" || exit 1

echo "Starting Network Security Monitoring System..."

for file in honeypot.py detector.py dashboard.py auto_correlator.py correlator.py security.db
do
    if [ ! -f "$file" ]; then
        echo "Missing file: $file"
        exit 1
    fi
done

if pgrep -f '[p]ython.*(honeypot|detector|dashboard|auto_correlator)\.py' > /dev/null
then
    echo "Project processes are already running."
    exit 1
fi

mkdir -p runtime_logs
touch honeypot_logs.jsonl auth_events.jsonl

nohup python3 -u honeypot.py > runtime_logs/honeypot.log 2>&1 < /dev/null &
HONEYPOT_PID=$!

nohup python3 -u detector.py > runtime_logs/detector.log 2>&1 < /dev/null &
DETECTOR_PID=$!

nohup venv/bin/python -u dashboard.py > runtime_logs/dashboard.log 2>&1 < /dev/null &
DASHBOARD_PID=$!

nohup python3 -u auto_correlator.py > runtime_logs/correlator.log 2>&1 < /dev/null &
CORRELATOR_PID=$!

echo "$HONEYPOT_PID $DETECTOR_PID $DASHBOARD_PID $CORRELATOR_PID" > system.pid

sleep 2

check_process() {
    if kill -0 "$2" 2>/dev/null; then
        echo "$1: RUNNING (PID $2)"
    else
        echo "$1: FAILED. Check runtime_logs."
    fi
}

echo ""
echo "SYSTEM STATUS"
echo "-----------------------------"

check_process "Honeypot" "$HONEYPOT_PID"
check_process "Detector" "$DETECTOR_PID"
check_process "Dashboard" "$DASHBOARD_PID"
check_process "Correlator" "$CORRELATOR_PID"

echo ""
echo "Dashboard: http://127.0.0.1:5000"
echo "Honeypot: http://192.168.56.101:8080"
echo "Correlation interval: 30 seconds"
echo "Runtime logs: runtime_logs/"


import sqlite3
import json
import time

from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "honeypot_logs.jsonl"
AUTH_LOG_FILE = BASE_DIR / "auth_events.jsonl"
ALERT_FILE = BASE_DIR / "alerts.jsonl"
DB_NAME = BASE_DIR / "security.db"

THRESHOLD = 10
WINDOW_SECONDS = 30

SENSITIVE_PATHS = {
    "/admin",
    "/login",
    "/config",
    "/backup"
}

PATH_THRESHOLD = 3
PATH_WINDOW_SECONDS = 30

AUTH_THRESHOLD = 5
AUTH_WINDOW_SECONDS = 60

requests = defaultdict(deque)
path_requests = defaultdict(deque)
auth_failures = defaultdict(deque)

last_alert = {}


def save_alert(alert):
    with sqlite3.connect(DB_NAME) as connection:
        connection.execute("""
            INSERT INTO alerts (
                timestamp,
                source_ip,
                attack_type,
                request_count,
                window_seconds,
                severity
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            alert["timestamp"],
            alert["source_ip"],
            alert["attack_type"],
            alert["request_count"],
            alert["window_seconds"],
            alert["severity"]
        ))

    with open(ALERT_FILE, "a") as file:
        file.write(json.dumps(alert) + "\n")

    print("\n[SECURITY ALERT]")
    print(json.dumps(alert, indent=4))


def check_threshold(
    source_ip,
    timestamp,
    history,
    threshold,
    window_seconds,
    attack_type,
    severity
):
    while history and timestamp - history[0] > window_seconds:
        history.popleft()

    if len(history) < threshold:
        return

    alert_key = (source_ip, attack_type)
    previous = last_alert.get(alert_key, float("-inf"))

    if timestamp - previous < window_seconds:
        return

    alert = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "source_ip": source_ip,
        "attack_type": attack_type,
        "request_count": len(history),
        "window_seconds": window_seconds,
        "severity": severity
    }

    save_alert(alert)
    last_alert[alert_key] = timestamp


def process_http_event(event):
    source_ip = event["source_ip"]

    timestamp = datetime.fromisoformat(
        event["timestamp"]
    ).timestamp()

    history = requests[source_ip]
    history.append(timestamp)

    check_threshold(
        source_ip,
        timestamp,
        history,
        THRESHOLD,
        WINDOW_SECONDS,
        "HIGH_HTTP_REQUEST_RATE",
        "MEDIUM"
    )

    raw_path = event.get("path", "/")
    path = urlsplit(raw_path).path.rstrip("/") or "/"
    path = path.lower()

    if path in SENSITIVE_PATHS:
        history = path_requests[source_ip]
        history.append(timestamp)

        check_threshold(
            source_ip,
            timestamp,
            history,
            PATH_THRESHOLD,
            PATH_WINDOW_SECONDS,
            "SENSITIVE_PATH_PROBING",
            "MEDIUM"
        )


def process_auth_event(event):
    if event.get("event_type") != "AUTH_FAILURE":
        return

    source_ip = event["source_ip"]

    timestamp = datetime.fromisoformat(
        event["timestamp"]
    ).timestamp()

    history = auth_failures[source_ip]
    history.append(timestamp)

    check_threshold(
        source_ip,
        timestamp,
        history,
        AUTH_THRESHOLD,
        AUTH_WINDOW_SECONDS,
        "AUTH_BRUTE_FORCE_PATTERN",
        "HIGH"
    )


def monitor_logs():
    print("Advanced Detection Engine Started")
    print("Active Rules:")
    print("1. HIGH_HTTP_REQUEST_RATE")
    print("2. SENSITIVE_PATH_PROBING")
    print("3. AUTH_BRUTE_FORCE_PATTERN")

    positions = {}

    sources = {
        "http": LOG_FILE,
        "auth": AUTH_LOG_FILE
    }

    try:
        while True:
            for source_type, path in sources.items():
                if not path.exists():
                    continue

                if source_type not in positions:
                    # Begin at the end of existing logs.
                    positions[source_type] = path.stat().st_size

                with open(path, "r") as file:
                    file.seek(0, 2)
                    size = file.tell()

                    if size < positions[source_type]:
                        positions[source_type] = 0

                    file.seek(positions[source_type])

                    while True:
                        line = file.readline()

                        if not line:
                            break

                        try:
                            event = json.loads(line)

                            if source_type == "http":
                                process_http_event(event)
                            else:
                                process_auth_event(event)

                        except (
                            json.JSONDecodeError,
                            KeyError,
                            ValueError,
                            TypeError
                        ) as error:
                            print("Skipped invalid event:", error)

                    positions[source_type] = file.tell()

            time.sleep(0.2)

    except KeyboardInterrupt:
        print("\nDetection engine stopped.")


if __name__ == "__main__":
    monitor_logs()

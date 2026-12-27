
import sqlite3
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "security.db"

CORRELATION_WINDOW = 600
MIN_ALERT_TYPES = 2

VALID_STATUSES = {
    "NEW",
    "INVESTIGATING",
    "RESOLVED"
}


def parse_time(value):
    return datetime.fromisoformat(value).timestamp()


def initialize_database(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS correlated_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            alert_types TEXT NOT NULL,
            alert_ids TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'NEW',
            UNIQUE(source_ip, alert_ids)
        )
    """)


def load_alerts(conn):
    conn.row_factory = sqlite3.Row

    rows = conn.execute("""
        SELECT id, timestamp, source_ip,
               attack_type, severity
        FROM alerts
        ORDER BY source_ip, timestamp, id
    """).fetchall()

    return [dict(row) for row in rows]


def build_sessions(alerts):
    grouped = {}

    for alert in alerts:
        grouped.setdefault(
            alert["source_ip"], []
        ).append(alert)

    sessions = []

    for source_ip, source_alerts in grouped.items():
        current = []
        start_time = None

        for alert in source_alerts:
            event_time = parse_time(alert["timestamp"])

            if not current:
                current = [alert]
                start_time = event_time

            elif event_time - start_time <= CORRELATION_WINDOW:
                current.append(alert)

            else:
                sessions.append((source_ip, current))
                current = [alert]
                start_time = event_time

        if current:
            sessions.append((source_ip, current))

    return sessions


def build_case(source_ip, alerts):
    alert_types = sorted({
        alert["attack_type"] for alert in alerts
    })

    if len(alert_types) < MIN_ALERT_TYPES:
        return None

    alert_ids = sorted(alert["id"] for alert in alerts)

    severity = (
        "HIGH"
        if any(
            alert["severity"] == "HIGH"
            for alert in alerts
        )
        else "MEDIUM"
    )

    return {
        "source_ip": source_ip,
        "first_seen": min(
            alerts,
            key=lambda a: parse_time(a["timestamp"])
        )["timestamp"],
        "last_seen": max(
            alerts,
            key=lambda a: parse_time(a["timestamp"])
        )["timestamp"],
        "alert_types": ",".join(alert_types),
        "alert_ids": ",".join(map(str, alert_ids)),
        "severity": severity
    }


def parse_ids(value):
    return {
        int(item)
        for item in value.split(",")
        if item.strip().isdigit()
    }


def choose_status(existing_cases, new_ids):
    matching = []

    for case in existing_cases:
        old_ids = parse_ids(case["alert_ids"])

        if old_ids & new_ids:
            matching.append(case["status"])

    # Preserve active investigations where possible.
    if "INVESTIGATING" in matching:
        return "INVESTIGATING"

    if "RESOLVED" in matching:
        return "RESOLVED"

    return "NEW"


def reconcile_cases(conn, desired_cases):
    existing = [
        dict(row)
        for row in conn.execute("""
            SELECT id, source_ip, alert_ids, status
            FROM correlated_cases
        """).fetchall()
    ]

    # Only reconcile sources represented by the
    # current set of qualifying cases.
    sources = {
        case["source_ip"]
        for case in desired_cases
    }

    for source_ip in sources:
        old_cases = [
            case for case in existing
            if case["source_ip"] == source_ip
        ]

        new_cases = [
            case for case in desired_cases
            if case["source_ip"] == source_ip
        ]

        # Preserve case IDs when an exact case exists.
        retained_ids = set()

        for case in new_cases:
            exact = next(
                (
                    old for old in old_cases
                    if old["alert_ids"] == case["alert_ids"]
                ),
                None
            )

            status = choose_status(
                old_cases,
                parse_ids(case["alert_ids"])
            )

            if exact:
                conn.execute("""
                    UPDATE correlated_cases
                    SET first_seen = ?,
                        last_seen = ?,
                        alert_types = ?,
                        severity = ?,
                        status = ?
                    WHERE id = ?
                """, (
                    case["first_seen"],
                    case["last_seen"],
                    case["alert_types"],
                    case["severity"],
                    status,
                    exact["id"]
                ))

                retained_ids.add(exact["id"])

            else:
                cursor = conn.execute("""
                    INSERT INTO correlated_cases (
                        source_ip,
                        first_seen,
                        last_seen,
                        alert_types,
                        alert_ids,
                        severity,
                        status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    case["source_ip"],
                    case["first_seen"],
                    case["last_seen"],
                    case["alert_types"],
                    case["alert_ids"],
                    case["severity"],
                    status
                ))

                retained_ids.add(cursor.lastrowid)

        # Remove superseded overlapping cases.
        for old in old_cases:
            if old["id"] not in retained_ids:
                conn.execute("""
                    DELETE FROM correlated_cases
                    WHERE id = ?
                """, (old["id"],))


def main():
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row

        initialize_database(conn)

        alerts = load_alerts(conn)
        sessions = build_sessions(alerts)

        desired_cases = []

        for source_ip, session_alerts in sessions:
            case = build_case(
                source_ip,
                session_alerts
            )

            if case:
                desired_cases.append(case)

        reconcile_cases(conn, desired_cases)

        conn.commit()

        rows = conn.execute("""
            SELECT id, source_ip, alert_ids,
                   alert_types, severity, status
            FROM correlated_cases
            ORDER BY id
        """).fetchall()

    print("\nCorrelation completed.")
    print("Total correlated cases:", len(rows))

    for row in rows:
        print(dict(row))


if __name__ == "__main__":
    main()

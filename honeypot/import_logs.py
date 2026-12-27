
import sqlite3
import json
from pathlib import Path

DB_NAME = "security.db"

def import_connections(cursor):
    file = Path("honeypot_logs.jsonl")

    if not file.exists():
        print("No connection logs found.")
        return

    count = 0

    with file.open("r") as f:
        for line in f:
            if not line.strip():
                continue

            try:
                event = json.loads(line)

                cursor.execute("""
                    INSERT INTO connections (
                        timestamp,
                        source_ip,
                        source_port,
                        destination_ip,
                        destination_port,
                        method,
                        path,
                        event_type
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["timestamp"],
                    event["source_ip"],
                    event["source_port"],
                    event["destination_ip"],
                    event["destination_port"],
                    event["method"],
                    event["path"],
                    event["event_type"]
                ))

                count += 1

            except (json.JSONDecodeError, KeyError) as e:
                print("Skipped invalid event:", e)

    print(f"Imported {count} connections.")


def import_alerts(cursor):
    file = Path("alerts.jsonl")

    if not file.exists():
        print("No alert logs found.")
        return

    count = 0

    with file.open("r") as f:
        for line in f:
            if not line.strip():
                continue

            try:
                alert = json.loads(line)

                cursor.execute("""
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

                count += 1

            except (json.JSONDecodeError, KeyError) as e:
                print("Skipped invalid alert:", e)

    print(f"Imported {count} alerts.")


def main():
    connection = sqlite3.connect(DB_NAME)

    try:
        cursor = connection.cursor()

        import_connections(cursor)
        import_alerts(cursor)

        connection.commit()
        print("Database import completed successfully!")

    finally:
        connection.close()


if __name__ == "__main__":
    main()

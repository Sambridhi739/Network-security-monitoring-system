
import sqlite3

DB_NAME = "security.db"

def initialize_database():
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS connections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            source_port INTEGER,
            destination_ip TEXT,
            destination_port INTEGER,
            method TEXT,
            path TEXT,
            event_type TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            attack_type TEXT,
            request_count INTEGER,
            window_seconds INTEGER,
            severity TEXT,
            status TEXT DEFAULT 'NEW'
        )
    """)

    connection.commit()
    connection.close()

    print("Security database initialized successfully!")

if __name__ == "__main__":
    initialize_database()

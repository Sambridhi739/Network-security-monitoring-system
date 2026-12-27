
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import json

BASE_DIR = Path(__file__).resolve().parent

HOST = "192.168.56.101"
PORT = 8080

DB_NAME = BASE_DIR / "security.db"
LOG_FILE = BASE_DIR / "honeypot_logs.jsonl"
AUTH_LOG_FILE = BASE_DIR / "auth_events.jsonl"


class HoneypotHandler(BaseHTTPRequestHandler):

    def log_event(self):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "destination_ip": HOST,
            "destination_port": PORT,
            "method": self.command,
            "path": self.path,
            "event_type": "HTTP_REQUEST"
        }

        with open(LOG_FILE, "a") as logfile:
            logfile.write(json.dumps(event) + "\n")

        with sqlite3.connect(DB_NAME) as connection:
            connection.execute("""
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

        print("[HONEYPOT EVENT]", event)

    def log_auth_failure(self):
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "event_type": "AUTH_FAILURE",
            "service": "SIMULATED_HTTP_LOGIN",
            "success": False
        }

        with open(AUTH_LOG_FILE, "a") as logfile:
            logfile.write(json.dumps(event) + "\n")

        print("[AUTH FAILURE]", event)

    def do_GET(self):
        self.log_event()

        body = (
            b"<h1>Internal Server</h1>"
            b"<p>Service unavailable.</p>"
        )

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.log_event()

        if self.path == "/auth-test":
            # Reject simulated authentication attempts.
            # No request body or credentials are stored.
            self.log_auth_failure()

            body = b"Authentication failed"

            self.send_response(401)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    server = HTTPServer((HOST, PORT), HoneypotHandler)

    print(f"Honeypot running at http://{HOST}:{PORT}")
    print("Simulated authentication endpoint: /auth-test")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping honeypot...")
    finally:
        server.server_close()

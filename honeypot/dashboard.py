import json
from incident_report import generate_report
from export_pdf import export_pdf

from flask import (
    Flask, render_template_string,
    request, redirect, url_for, abort, send_from_directory
)
from pathlib import Path
import sqlite3

from dashboard_auth import setup_auth

app = Flask(__name__)
setup_auth(app)

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "security.db"

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1">
    <meta http-equiv="refresh" content="15">

    <title>Network Security Dashboard</title>

    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            background: #0f172a;
            color: white;
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 25px;
        }

        h1 {
            color: #38bdf8;
        }

        h2 {
            color: #e2e8f0;
        }

        p {
            color: #94a3b8;
        }

        .cards {
            display: flex;
            flex-wrap: wrap;
            gap: 20px;
            margin-top: 25px;
        }

        .card {
            background: #1e293b;
            padding: 25px;
            border-radius: 12px;
            flex: 1;
            min-width: 180px;
        }

        .number {
            color: #38bdf8;
            font-size: 36px;
            font-weight: bold;
        }

        .section {
            background: #1e293b;
            margin-top: 30px;
            padding: 20px;
            border-radius: 12px;
            overflow-x: auto;
        }

        .chart-container {
            height: 320px;
            position: relative;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
            font-size: 13px;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #334155;
            overflow-wrap: anywhere;
            vertical-align: middle;
        }

        th {
            background: #334155;
        }

        tr:hover {
            background: #273449;
        }

        .severity-high {
            color: #f87171;
            font-weight: bold;
        }

        .severity-medium {
            color: #fbbf24;
            font-weight: bold;
        }

        .severity-low {
            color: #4ade80;
            font-weight: bold;
        }

        input, select {
            background: #334155;
            color: white;
            border: 1px solid #64748b;
            padding: 10px;
            border-radius: 6px;
            max-width: 100%;
        }

        button {
            background: #38bdf8;
            color: #0f172a;
            border: none;
            border-radius: 6px;
            padding: 10px 14px;
            cursor: pointer;
        }

        button:hover {
            background: #7dd3fc;
        }

        a {
            color: #38bdf8;
            margin-left: 12px;
        }

        .status-form {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .footer {
            margin-top: 35px;
            text-align: center;
            color: #64748b;
            font-size: 13px;
        }
    </style>
</head>

<body>

<div style="text-align:right;">
    <p>Logged in as: {{ current_user.username }}</p>

    <form method="POST" action="{{ url_for('logout') }}">
        <input type="hidden"
               name="csrf_token"
               value="{{ csrf_token() }}">

        <button type="submit">Logout</button>
    </form>
</div>


<h1>Network Security Monitor</h1>
<p>Automated Honeypot Threat Detection System</p>

<!-- Dashboard Statistics -->

<div class="cards">

    <div class="card">
        <p>Total Connections</p>
        <div class="number">{{ connections }}</div>
    </div>

    <div class="card">
        <p>Security Alerts</p>
        <div class="number">{{ alert_count }}</div>
    </div>

    <div class="card">
        <p>Unique Source IPs</p>
        <div class="number">{{ unique_ips }}</div>
    </div>

    <div class="card">
        <p>Correlated Cases</p>
        <div class="number">{{ case_count }}</div>
    </div>

</div>

<!-- HTTP Traffic Graph -->

<div class="section">
    <h2>HTTP Traffic Over Time</h2>
    <p>Requests grouped by recorded minute (UTC)</p>

    <div class="chart-container">
        <canvas id="trafficChart"></canvas>
    </div>
</div>

<!-- Alert Severity Chart -->

<div class="section">
    <h2>Alert Severity Distribution</h2>
    <p>Security alerts grouped by severity</p>

    <div class="chart-container">
        <canvas id="severityChart"></canvas>
    </div>
</div>

<!-- Source IP Investigation -->

<div class="section">
    <h2>Source IP Investigation</h2>
    <p>Filter security events by source IP address</p>

    <form method="GET" action="/">
        <input
            type="text"
            name="source_ip"
            placeholder="Enter source IP"
            value="{{ selected_ip }}"
        >

        <button type="submit">Search</button>
        <a href="/">Clear Filter</a>
    </form>

    {% if selected_ip %}
        <p>Showing results for: {{ selected_ip }}</p>
    {% endif %}
</div>

<!-- Correlated Investigation Cases -->

<div class="section">

    <h2>Correlated Investigation Cases</h2>
    <p>
        Related security alerts grouped by
        source IP and time window
    </p>

    <table>
        <tr>
            <th>Case ID</th>
            <th>Source IP</th>
            <th>First Seen (UTC)</th>
            <th>Last Seen (UTC)</th>
            <th>Alert IDs</th>
            <th>Detection Types</th>
            <th>Severity</th>
            <th>Status</th>
            <th>Report</th>
        </tr>

        {% for case in correlated_cases %}

        <tr>
            <td>{{ case["id"] }}</td>
            <td>{{ case["source_ip"] }}</td>
            <td>{{ case["first_seen"] }}</td>
            <td>{{ case["last_seen"] }}</td>
            <td>{{ case["alert_ids"] }}</td>
            <td>{{ case["alert_types"] }}</td>

            <td class="severity-{{ case['severity']|lower }}">
                {{ case["severity"] }}
            </td>

            <td>{{ case["status"] }}</td>
            <td>
                <form method="POST"
      action="{{ url_for('generate_and_download_report', case_id=case['id']) }}">
        <input type="hidden"
               name="csrf_token"
               value="{{ csrf_token() }}">
    
    <button type="submit">Generate &amp; Download PDF</button>
</form>
            </td>
        </tr>

        {% else %}
        <tr>
            <td colspan="9">
                No correlated investigation cases found.
            </td>
        </tr>
        {% endfor %}
    </table>
</div>

<!-- Recent Security Alerts -->

<div class="section">

    <h2>Recent Security Alerts</h2>

    <table>
        <tr>
            <th>ID</th>
            <th>Time (UTC)</th>
            <th>Source IP</th>
            <th>Attack Type</th>
            <th>Severity</th>
            <th>Investigation Status</th>
        </tr>

        {% for alert in alerts %}

        <tr>
            <td>{{ alert["id"] }}</td>
            <td>{{ alert["timestamp"] }}</td>
            <td>{{ alert["source_ip"] }}</td>
            <td>{{ alert["attack_type"] }}</td>

            <td class="severity-{{ alert['severity']|lower }}">
                {{ alert["severity"] }}
            </td>

            <td>
                <form
                    class="status-form"
                    method="POST"
                    action="{{ url_for(
                        'update_alert',
                        alert_id=alert['id']
                    ) }}"
                >
        <input type="hidden"
               name="csrf_token"
               value="{{ csrf_token() }}">
    
                    <input
                        type="hidden"
                        name="source_ip"
                        value="{{ selected_ip }}"
                    >

                    <select name="status">
                        {% for option in
                           ["NEW", "INVESTIGATING", "RESOLVED"] %}

                        <option value="{{ option }}"
                            {% if alert["status"] == option %}
                                selected
                            {% endif %}
                        >
                            {{ option }}
                        </option>

                        {% endfor %}
                    </select>

                    <button type="submit">Update</button>
                </form>
            </td>
        </tr>

        {% else %}
        <tr>
            <td colspan="6">
                No security alerts found.
            </td>
        </tr>
        {% endfor %}
    </table>
</div>

<!-- Recent HTTP Connections -->

<div class="section">

    <h2>Recent HTTP Connections</h2>

    <table>
        <tr>
            <th>Time (UTC)</th>
            <th>Source IP</th>
            <th>Source Port</th>
            <th>Method</th>
            <th>Path</th>
        </tr>

        {% for event in events %}

        <tr>
            <td>{{ event["timestamp"] }}</td>
            <td>{{ event["source_ip"] }}</td>
            <td>{{ event["source_port"] }}</td>
            <td>{{ event["method"] }}</td>
            <td>{{ event["path"] }}</td>
        </tr>

        {% else %}
        <tr>
            <td colspan="5">No connections found.</td>
        </tr>
        {% endfor %}
    </table>
</div>

<!-- Top Source IPs -->

<div class="section">

    <h2>Top Source IP Addresses</h2>

    <table>
        <tr>
            <th>Source IP</th>
            <th>Total HTTP Requests</th>
        </tr>

        {% for source in top_sources %}

        <tr>
            <td>{{ source["source_ip"] }}</td>
            <td>{{ source["total_requests"] }}</td>
        </tr>

        {% else %}
        <tr>
            <td colspan="2">
                No source IPs recorded.
            </td>
        </tr>
        {% endfor %}
    </table>
</div>


<div class="section">

    <h2>Cisco Network Security Audit</h2>

    <p>Offline Cisco IOS configuration analysis</p>

    {% if cisco_audit %}

    <p>Device: {{ cisco_audit["device"] }}</p>

    <p>
        Audit time (UTC):
        {{ cisco_audit.get("audit_timestamp", "Not recorded") }}
    </p>

    <div class="cards">

        <div class="card">
            <p>Total Findings</p>
            <div class="number">
                {{ cisco_audit["total_findings"] }}
            </div>
        </div>

        {% for level in ["HIGH", "MEDIUM", "LOW"] %}

        <div class="card">
            <p>{{ level }} Severity</p>

            <div class="number severity-{{ level|lower }}">
                {{ cisco_audit["findings"]
                   | selectattr("severity", "equalto", level)
                   | list | length }}
            </div>
        </div>

        {% endfor %}

    </div>

    <table>

        <tr>
            <th>Security Finding</th>
            <th>Severity</th>
            <th>Description</th>
            <th>Recommendation</th>
        </tr>

        {% for finding in cisco_audit["findings"] %}

        <tr>
            <td>{{ finding["rule"] }}</td>

            <td class="severity-{{ finding['severity']|lower }}">
                {{ finding["severity"] }}
            </td>

            <td>{{ finding["description"] }}</td>

            <td>
                {{ finding.get(
                    "recommendation",
                    "Review this configuration setting."
                ) }}
            </td>
        </tr>

        {% else %}

        <tr>
            <td colspan="4">
                No weaknesses detected by current audit rules.
            </td>
        </tr>

        {% endfor %}

    </table>

    {% else %}

    <p>No Cisco audit results available.
       Run cisco_auditor.py first.</p>

    {% endif %}

</div>

<div class="footer">
    Kali Linux | Python | Flask | SQLite | Chart.js
    <p>Dashboard refreshes every 15 seconds</p>
</div>

<script>
    const chartLabels = {{ chart_labels | tojson }};
    const chartValues = {{ chart_values | tojson }};
    const severityValues = {{ severity_values | tojson }};

    // HTTP Traffic Graph

    const trafficCanvas =
        document.getElementById("trafficChart");

    if (typeof Chart !== "undefined" && trafficCanvas) {

        new Chart(trafficCanvas, {
            type: "line",

            data: {
                labels: chartLabels,

                datasets: [{
                    label: "HTTP Requests",
                    data: chartValues,
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56,189,248,0.15)",
                    borderWidth: 2,
                    tension: 0,
                    pointRadius: 5,
                    pointHoverRadius: 8,
                    fill: true
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                scales: {
                    x: {
                        ticks: {
                            color: "#94a3b8",
                            maxRotation: 45
                        }
                    },

                    y: {
                        beginAtZero: true,
                        ticks: {
                            color: "#94a3b8",
                            precision: 0
                        }
                    }
                },

                plugins: {
                    legend: {
                        labels: {
                            color: "#ffffff"
                        }
                    }
                }
            }
        });
    }

    // Alert Severity Distribution

    const severityCanvas =
        document.getElementById("severityChart");

    if (typeof Chart !== "undefined" && severityCanvas) {

        new Chart(severityCanvas, {
            type: "doughnut",

            data: {
                labels: ["LOW", "MEDIUM", "HIGH"],

                datasets: [{
                    data: severityValues,
                    backgroundColor: [
                        "#4ade80",
                        "#fbbf24",
                        "#f87171"
                    ],
                    borderWidth: 0
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: false,

                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: "#ffffff"
                        }
                    }
                }
            }
        });
    }
</script>

</body>
</html>
"""



def load_cisco_audit():
    audit_file = (
        BASE_DIR.parent
        / "cisco-audit"
        / "audit_results.json"
    )

    try:
        with audit_file.open("r", encoding="utf-8") as file:
            return json.load(file)

    except (OSError, ValueError):
        return None


@app.route("/")
def dashboard():

    selected_ip = request.args.get("source_ip", "").strip()

    with sqlite3.connect(DB_NAME) as conn:

        conn.row_factory = sqlite3.Row

        # Total connections
        connections = conn.execute(
            "SELECT COUNT(*) FROM connections"
        ).fetchone()[0]

        # Total alerts
        alert_count = conn.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        # Unique source IPs
        unique_ips = conn.execute("""
            SELECT COUNT(DISTINCT source_ip)
            FROM connections
        """).fetchone()[0]

        # Total correlated cases
        case_count = conn.execute(
            "SELECT COUNT(*) FROM correlated_cases"
        ).fetchone()[0]

        # Correlated investigation cases
        correlated_cases = conn.execute("""
            SELECT
                id,
                source_ip,
                first_seen,
                last_seen,
                alert_types,
                alert_ids,
                severity,
                status
            FROM correlated_cases
            WHERE (? = '' OR source_ip = ?)
            ORDER BY id DESC
            LIMIT 20
        """, (selected_ip, selected_ip)).fetchall()

        # Recent security alerts
        alerts = conn.execute("""
            SELECT id, timestamp, source_ip,
                   attack_type, severity, status
            FROM alerts
            WHERE (? = '' OR source_ip = ?)
            ORDER BY id DESC
            LIMIT 10
        """, (selected_ip, selected_ip)).fetchall()

        # Recent HTTP connections
        events = conn.execute("""
            SELECT timestamp, source_ip,
                   source_port, method, path
            FROM connections
            WHERE (? = '' OR source_ip = ?)
            ORDER BY id DESC
            LIMIT 10
        """, (selected_ip, selected_ip)).fetchall()

        # Top source IP addresses
        top_sources = conn.execute("""
            SELECT source_ip,
                   COUNT(*) AS total_requests
            FROM connections
            GROUP BY source_ip
            ORDER BY total_requests DESC
            LIMIT 10
        """).fetchall()

        # HTTP traffic grouped by minute
        traffic = conn.execute("""
            SELECT
                strftime('%Y-%m-%d %H:%M', timestamp)
                    AS minute,
                COUNT(*) AS requests
            FROM connections
            WHERE timestamp IS NOT NULL
            GROUP BY minute
            ORDER BY minute DESC
            LIMIT 30
        """).fetchall()

        # Severity distribution
        severity_rows = conn.execute("""
            SELECT severity, COUNT(*) AS total
            FROM alerts
            GROUP BY severity
        """).fetchall()

    # Chronological order
    traffic = list(reversed(traffic))

    chart_labels = [
        row["minute"] for row in traffic
    ]

    chart_values = [
        row["requests"] for row in traffic
    ]

    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0
    }

    for row in severity_rows:
        level = (row["severity"] or "").upper()

        if level in severity_counts:
            severity_counts[level] = row["total"]

    severity_values = [
        severity_counts["LOW"],
        severity_counts["MEDIUM"],
        severity_counts["HIGH"]
    ]

    return render_template_string(
        HTML,
        cisco_audit=load_cisco_audit(),
        connections=connections,
        alert_count=alert_count,
        unique_ips=unique_ips,
        case_count=case_count,
        correlated_cases=correlated_cases,
        alerts=alerts,
        events=events,
        top_sources=top_sources,
        selected_ip=selected_ip,
        chart_labels=chart_labels,
        chart_values=chart_values,
        severity_values=severity_values
    )


@app.route("/update-alert/<int:alert_id>", methods=["POST"])
def update_alert(alert_id):

    allowed_statuses = {
        "NEW",
        "INVESTIGATING",
        "RESOLVED"
    }

    new_status = request.form.get("status", "")

    if new_status not in allowed_statuses:
        abort(400, description="Invalid alert status")

    with sqlite3.connect(DB_NAME) as conn:

        cursor = conn.execute("""
            UPDATE alerts
            SET status = ?
            WHERE id = ?
        """, (new_status, alert_id))

        if cursor.rowcount == 0:
            abort(404, description="Alert not found")

    selected_ip = request.form.get(
        "source_ip", ""
    ).strip()

    if selected_ip:
        return redirect(
            url_for("dashboard", source_ip=selected_ip)
        )

    return redirect(url_for("dashboard"))




@app.route("/download-report/<int:case_id>")
def download_report(case_id):
    report_dir = BASE_DIR / "reports"
    filename = f"incident_case_{case_id}.pdf"

    with sqlite3.connect(DB_NAME) as conn:
        case = conn.execute(
            "SELECT id FROM correlated_cases WHERE id = ?",
            (case_id,)
        ).fetchone()

    if case is None:
        abort(404, description="Case not found")

    if not (report_dir / filename).is_file():
        abort(404, description="PDF report not found")

    return send_from_directory(
        str(report_dir),
        filename,
        as_attachment=True,
        mimetype="application/pdf"
    )


@app.route("/generate-report/<int:case_id>", methods=["POST"])
def generate_and_download_report(case_id):
    with sqlite3.connect(DB_NAME) as conn:
        case = conn.execute(
            "SELECT id FROM correlated_cases WHERE id = ?",
            (case_id,)
        ).fetchone()

    if case is None:
        abort(404, description="Case not found")

    try:
        generate_report(case_id)
        export_pdf(case_id)
    except Exception:
        app.logger.exception("Report generation failed")
        abort(500, description="Report generation failed")

    filename = f"incident_case_{case_id}.pdf"
    report_dir = BASE_DIR / "reports"

    if not (report_dir / filename).is_file():
        abort(500, description="Generated PDF not found")

    return send_from_directory(
        str(report_dir),
        filename,
        as_attachment=True,
        mimetype="application/pdf"
    )

if __name__ == "__main__":

    print("Starting Network Security Dashboard...")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

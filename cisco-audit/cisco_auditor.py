
from pathlib import Path
from datetime import datetime, timezone
import json
import re
import sys

BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "audit_results.json"

CONFIG_FILE = (
    Path(sys.argv[1])
    if len(sys.argv) > 1
    else BASE_DIR / "sample_router.cfg"
)


def audit_config(config_text):

    findings = []

    def add_finding(
        rule,
        severity,
        description,
        recommendation
    ):
        findings.append({
            "rule": rule,
            "severity": severity,
            "description": description,
            "recommendation": recommendation
        })

    lines = [
        line.strip().lower()
        for line in config_text.splitlines()
    ]

    # Rule 1: Telnet
    for line in lines:
        if line.startswith("transport input"):
            transports = line.split()[2:]

            if "telnet" in transports or "all" in transports:
                add_finding(
                    "TELNET_ENABLED",
                    "HIGH",
                    "Telnet is permitted for remote management.",
                    "Configure SSH and restrict VTY access "
                    "using transport input ssh."
                )
                break

    # Rule 2: HTTP management
    if "ip http server" in lines:
        add_finding(
            "HTTP_MANAGEMENT_ENABLED",
            "MEDIUM",
            "Unencrypted HTTP management is enabled.",
            "Disable HTTP management using "
            "no ip http server. Use secure management "
            "only when required."
        )

    # Rule 3: Default SNMP community
    for line in lines:
        if re.match(
            r"^snmp-server community (public|private)(\s|$)",
            line
        ):
            add_finding(
                "DEFAULT_SNMP_COMMUNITY",
                "HIGH",
                "A commonly known SNMP community is configured.",
                "Remove default community strings and "
                "prefer SNMPv3 with authentication "
                "and encryption."
            )
            break

    # Rule 4: SSH version
    if "ip ssh version 2" not in lines:
        add_finding(
            "SSH_VERSION_2_NOT_EXPLICIT",
            "MEDIUM",
            "SSH version 2 is not explicitly configured.",
            "Verify platform support and configure "
            "ip ssh version 2 where applicable."
        )

    # Rule 5: Login protection
    if not any(
        line.startswith("login block-for")
        for line in lines
    ):
        add_finding(
            "LOGIN_PROTECTION_NOT_CONFIGURED",
            "LOW",
            "Login blocking is not explicitly configured.",
            "Consider login block-for 120 attempts 3 "
            "within 60, according to the device's "
            "security policy."
        )

    return findings


def get_hostname(config_text):

    match = re.search(
        r"^\s*hostname\s+(\S+)",
        config_text,
        re.MULTILINE | re.IGNORECASE
    )

    if match:
        return match.group(1)

    return "UNKNOWN_DEVICE"


def main():

    if not CONFIG_FILE.is_file():
        print("Configuration file not found.")
        return

    config_text = CONFIG_FILE.read_text(
        encoding="utf-8"
    )

    device = get_hostname(config_text)
    findings = audit_config(config_text)

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in findings:
        severity_counts[finding["severity"]] += 1

    report = {
        "device": device,
        "configuration_file": CONFIG_FILE.name,
        "audit_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "findings": findings
    }

    REPORT_FILE.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\nCISCO CONFIGURATION SECURITY AUDIT")
    print("=" * 45)

    print("Device:", device)
    print("Total findings:", len(findings))

    print("\nSEVERITY SUMMARY")

    for level, count in severity_counts.items():
        print(f"{level}: {count}")

    print("\nSECURITY FINDINGS")

    for number, finding in enumerate(findings, 1):

        print("\n" + "-" * 45)

        print(
            f"Finding {number}: "
            f"{finding['rule']}"
        )

        print("Severity:", finding["severity"])

        print(
            "Description:",
            finding["description"]
        )

        print(
            "Recommendation:",
            finding["recommendation"]
        )

    if not findings:
        print("No weaknesses detected by current rules.")

    print("\nAudit completed successfully.")
    print("Report saved to:", REPORT_FILE)


if __name__ == "__main__":
    main()

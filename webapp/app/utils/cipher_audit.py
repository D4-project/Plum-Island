"""Prepare TLS audit results for the IP observation view."""

import json
from textwrap import dedent

AUDIT_IDS = {"cipher-audit", "cypher-audit", "cypher-list"}
SUMMARY_FIELDS = ("Post-Quantum Cryptography", "tls_supported", "sni_requested")


def _read_text(output):
    """Split archived NSE text into top-level fields and diagnostic details."""
    summary = {}
    details = []
    in_details = False
    for line in dedent(output.strip("\r\n")).splitlines():
        key, separator, value = line.partition(":")
        if not in_details and separator and key == "details":
            in_details = True
            if value.strip():
                details.append(value.strip())
        elif not in_details and separator and key in SUMMARY_FIELDS and value.strip():
            summary.setdefault(key, value.strip())
        else:
            details.append(line)
    return summary, dedent("\n".join(details).strip("\n")).strip()


def cipher_audit_display(script):
    """Prefer structured Nmap fields and keep text-only observations readable."""
    if script.get("id") not in AUDIT_IDS:
        return None

    output = script.get("output")
    summary, details = _read_text(output if isinstance(output, str) else "")
    for key in SUMMARY_FIELDS:
        value = script.get(key)
        if isinstance(value, bool):
            summary[key] = str(value)
        elif isinstance(value, str) and value.strip():
            summary[key] = value.strip()

    if not details and script.get("details"):
        details = json.dumps(script["details"], ensure_ascii=False, indent=2)

    return {
        "summary": [(key, summary[key]) for key in SUMMARY_FIELDS if key in summary],
        "details": details,
    }

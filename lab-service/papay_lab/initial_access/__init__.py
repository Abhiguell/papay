"""Initial-access scenarios (narrative only).

Each scenario tells the story of how a fictional attacker got in, which red
flags were visible, where a defender could have stopped it, and which controls
prevent it. Running the stage only writes timeline events: nothing is sent,
downloaded, executed or logged into. All names use the reserved ``.example``
domain and fictional identifiers.
"""
from __future__ import annotations

import random

from ..incident_manager import log_event
from ..storage import Storage

SCENARIOS: dict[str, dict] = {
    "phishing_attachment": {
        "label": "Phishing email attachment",
        "summary": "A finance clerk opens a fake vendor invoice attachment.",
        "timeline": [
            ("info", "Email received by finance@papay-demo.example from billing@vend0r-invoices.example: "
                     "'URGENT: overdue invoice 0042'."),
            ("low", "Attachment invoice_0042.pdf.exe opened by the finance clerk (simulated)."),
            ("medium", "Simulated attacker foothold established on the finance workstation."),
        ],
        "red_flags": [
            "Look-alike sender domain ('vend0r' spelled with a zero)",
            "Urgent, pressuring subject line",
            "Double file extension .pdf.exe",
            "Invoice from a supplier the team does not use",
        ],
        "missed_detections": [
            "Email gateway could have quarantined the executable attachment",
            "Endpoint protection could have blocked an unsigned program started from Downloads",
            "The clerk could have reported the email with a one-click report button",
        ],
        "controls": [
            "Block executable attachments at the email gateway",
            "Show file extensions on all workstations",
            "Phishing awareness training with an easy way to report emails",
            "Application allow-listing on finance workstations",
        ],
    },
    "malicious_download": {
        "label": "Malicious software download",
        "summary": "A staff member installs a free 'invoice converter' from an unofficial website.",
        "timeline": [
            ("info", "Staff searched for 'free invoice converter' and clicked a sponsored result."),
            ("low", "Unsigned installer free-invoice-tool-setup.exe downloaded from tools-free-download.example."),
            ("medium", "Installer granted administrator rights and ran (simulated); attacker foothold established."),
        ],
        "red_flags": [
            "Unofficial download site reached through an advert",
            "Installer has no verified publisher or code signature",
            "Program asked for administrator rights",
        ],
        "missed_detections": [
            "Web filtering could have blocked the unclassified download site",
            "Policy could have prevented installs without IT approval",
            "Endpoint detection could have flagged an unsigned installer requesting admin rights",
        ],
        "controls": [
            "Approved software catalogue and application allow-listing",
            "Least privilege: no local administrator rights for daily work",
            "Web filtering for newly registered and uncategorised domains",
        ],
    },
    "compromised_credentials": {
        "label": "Compromised credentials",
        "summary": "An attacker signs in with a password reused from another breach.",
        "timeline": [
            ("info", "Credentials for finance.admin@papay-demo.example appear in a fictional breach list."),
            ("medium", "Remote-access sign-in for finance.admin at 03:12 from an unusual country; no MFA challenge."),
            ("medium", "Signed-in account browses finance file shares (simulated); attacker foothold established."),
        ],
        "red_flags": [
            "Sign-in at 03:12, outside working hours",
            "New country and device for this account",
            "Password reused on another service",
            "No multi-factor authentication on remote access",
        ],
        "missed_detections": [
            "MFA would have stopped the sign-in even with the right password",
            "An impossible-travel or unusual-location alert could have fired",
            "Breached-password screening could have forced a reset",
        ],
        "controls": [
            "Multi-factor authentication on every remote and admin login",
            "Unique passwords via a password manager",
            "Breached-password screening",
            "Alerting on unusual sign-in time, location and device",
        ],
    },
    "unpatched_service": {
        "label": "Unpatched internet-facing service",
        "summary": "An outdated file-transfer server exposed to the internet is exploited.",
        "timeline": [
            ("info", "Automated scan finds files.papay-demo.example running an outdated file-transfer service "
                     "(fictional advisory LAB-ADV-2026-01)."),
            ("medium", "Publicly known weakness used against the outdated service (simulated)."),
            ("medium", "Attacker gains a foothold on the file-transfer server and reaches the finance share (simulated)."),
        ],
        "red_flags": [
            "Service months behind on vendor patches",
            "Service exposed to the internet without a business need",
            "Vendor security advisory not acted on",
        ],
        "missed_detections": [
            "Regular vulnerability scans would have listed the outdated version",
            "A patch deadline policy would have escalated the overdue update",
            "Network segmentation could have kept the server away from finance files",
        ],
        "controls": [
            "Patch management with fixed deadlines for critical updates",
            "Reduce internet exposure; put admin services behind VPN",
            "Scheduled vulnerability scanning",
            "Network segmentation between servers and finance data",
        ],
    },
}

CHOICES = tuple(SCENARIOS) + ("random",)


def resolve(choice: str, seed: int) -> str:
    if choice == "random":
        return random.Random(seed * 7 + 1).choice(list(SCENARIOS))
    return choice


def describe(vector: str | None) -> dict | None:
    if not vector or vector not in SCENARIOS:
        return None
    s = SCENARIOS[vector]
    return {
        "id": vector,
        "label": s["label"],
        "summary": s["summary"],
        "red_flags": s["red_flags"],
        "missed_detections": s["missed_detections"],
        "controls": s["controls"],
    }


def run(storage: Storage, session_id: str, vector: str) -> dict:
    s = SCENARIOS[vector]
    log_event(storage, session_id, "access", "access_scenario", "info",
              f"Initial access scenario: {s['label']}. Narrative only; nothing is sent, downloaded or executed.",
              details={"vector": vector})
    for severity, message in s["timeline"]:
        log_event(storage, session_id, "access", "access_event", severity, message, details={"vector": vector})
    for item in s["missed_detections"]:
        log_event(storage, session_id, "access", "missed_detection", "low", f"Missed detection opportunity: {item}.",
                  details={"vector": vector})
    log_event(storage, session_id, "access", "initial_access", "high",
              f"Initial access achieved (simulated) via {s['label'].lower()}.", details={"vector": vector})
    return describe(vector)

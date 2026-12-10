#!/usr/bin/env python3
"""
Phishing Email Analyzer
-----------------------
A lightweight triage tool that inspects an email (.eml or plain text) and
flags common phishing indicators, the same checks a SOC analyst performs
manually during an email investigation:

  * Lookalike / typosquatted sender domains
  * Links that point somewhere other than the sender's domain
  * Links using raw IP addresses, URL shorteners or suspicious TLDs
  * Urgency, reward-lure and credential-harvesting language
  * Display name / sender role mismatches
  * SPF / DKIM / DMARC failures (when headers are available)

Each finding adds to a risk score, and the tool returns a verdict:
LOW, MEDIUM or HIGH risk.

Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import email
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from email import policy
from pathlib import Path
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Indicator lists (tune these for your organisation)
# --------------------------------------------------------------------------

URGENCY_PHRASES = [
    "urgent", "immediately", "within 24 hours", "before this friday",
    "act now", "as soon as possible", "final notice", "account will be",
    "suspended", "expires today", "last chance", "deadline",
]

REWARD_PHRASES = [
    "you've earned", "you have won", "congratulations", "gift card",
    "fully paid", "bonus", "reward", "prize", "free", "claim your",
    "collect your", "refund",
]

CREDENTIAL_PHRASES = [
    "verify your account", "confirm your", "login", "log in", "sign in",
    "password", "update your details", "validate", "click the link",
    "click here",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly",
}

SUSPICIOUS_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".country", ".gq", ".tk"}

URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
ADDR_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

# Weights used to build the risk score
WEIGHTS = {
    "typosquat": 40,
    "link_mismatch": 25,
    "ip_url": 25,
    "shortener": 15,
    "suspicious_tld": 15,
    "auth_fail": 30,
    "urgency": 10,
    "reward": 10,
    "credential": 15,
    "role_mismatch": 10,
}


# --------------------------------------------------------------------------
# Data structures
# --------------------------------------------------------------------------

@dataclass
class Finding:
    category: str
    detail: str
    score: int


@dataclass
class Report:
    sender: str = ""
    sender_domain: str = ""
    recipient: str = ""
    subject: str = ""
    urls: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(f.score for f in self.findings))

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "HIGH RISK - likely phishing"
        if self.score >= 30:
            return "MEDIUM RISK - suspicious, verify before acting"
        return "LOW RISK - no strong indicators found"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["score"] = self.score
        data["verdict"] = self.verdict
        return data


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def levenshtein(a: str, b: str) -> int:
    """Edit distance between two strings (insertions, deletions, substitutions)."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,          # deletion
                current[j - 1] + 1,       # insertion
                previous[j - 1] + (ca != cb),  # substitution
            ))
        previous = current
    return previous[-1]


def domain_of(address: str) -> str:
    match = ADDR_RE.search(address or "")
    return match.group(1).lower() if match else ""


def registered_part(domain: str) -> str:
    """Rough 'example.com' from 'mail.example.com' (good enough for triage)."""
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def find_phrases(text: str, phrases: list[str]) -> list[str]:
    lowered = text.lower()
    return [p for p in phrases if p in lowered]


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def load_email(raw: str) -> tuple[dict, str]:
    """Return (headers, body) from an .eml string or a simple pasted email."""
    msg = email.message_from_string(raw, policy=policy.default)
    headers = {k.lower(): str(v) for k, v in msg.items()}

    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    parts.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    continue
        body = "\n".join(parts)
    else:
        try:
            body = msg.get_content()
        except (LookupError, UnicodeDecodeError, KeyError):
            body = msg.get_payload() or ""
    return headers, str(body)


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def check_typosquat(report: Report, trusted: list[str]) -> None:
    sender_reg = registered_part(report.sender_domain)
    candidates = set(trusted)
    if report.recipient:
        candidates.add(registered_part(domain_of(report.recipient)))

    for good in candidates:
        if not good or sender_reg == good:
            continue
        distance = levenshtein(sender_reg, good)
        if 0 < distance <= 2:
            report.findings.append(Finding(
                "typosquat",
                f"Sender domain '{sender_reg}' is {distance} character(s) away "
                f"from trusted domain '{good}' (lookalike domain)",
                WEIGHTS["typosquat"],
            ))


def check_links(report: Report, body: str) -> None:
    report.urls = sorted(set(URL_RE.findall(body)))
    sender_reg = registered_part(report.sender_domain)

    for url in report.urls:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue

        try:
            ipaddress.ip_address(host)
            report.findings.append(Finding(
                "ip_url", f"Link uses a raw IP address: {url}", WEIGHTS["ip_url"]))
            continue
        except ValueError:
            pass

        if host in URL_SHORTENERS:
            report.findings.append(Finding(
                "shortener", f"Link uses a URL shortener that hides the destination: {url}",
                WEIGHTS["shortener"]))

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            report.findings.append(Finding(
                "suspicious_tld", f"Link uses a high-abuse top-level domain: {url}",
                WEIGHTS["suspicious_tld"]))

        if sender_reg and registered_part(host) != sender_reg:
            report.findings.append(Finding(
                "link_mismatch",
                f"Link domain '{registered_part(host)}' does not match sender domain "
                f"'{sender_reg}': {url}",
                WEIGHTS["link_mismatch"]))


def check_language(report: Report, text: str) -> None:
    for category, phrases in (
        ("urgency", URGENCY_PHRASES),
        ("reward", REWARD_PHRASES),
        ("credential", CREDENTIAL_PHRASES),
    ):
        hits = find_phrases(text, phrases)
        if hits:
            report.findings.append(Finding(
                category, f"{category.title()} language found: {', '.join(hits)}",
                WEIGHTS[category]))


def check_role_mismatch(report: Report, body: str) -> None:
    local_part = report.sender.split("@")[0].lower() if "@" in report.sender else ""
    signature = body.strip().lower().splitlines()[-3:] if body.strip() else []
    sig_text = " ".join(signature)
    if ("human resources" in sig_text or "hr team" in sig_text) and local_part and \
            not any(k in local_part for k in ("hr", "people", "humanresources")):
        report.findings.append(Finding(
            "role_mismatch",
            f"Signed by HR but sent from '{local_part}@' mailbox",
            WEIGHTS["role_mismatch"]))


def check_authentication(report: Report, headers: dict) -> None:
    auth = headers.get("authentication-results", "").lower()
    if not auth:
        return
    for mech in ("spf", "dkim", "dmarc"):
        match = re.search(rf"{mech}=(\w+)", auth)
        if match and match.group(1) in ("fail", "softfail", "none", "permerror"):
            report.findings.append(Finding(
                "auth_fail", f"{mech.upper()} result: {match.group(1)}", WEIGHTS["auth_fail"]))


# --------------------------------------------------------------------------
# Main analysis
# --------------------------------------------------------------------------

def analyze(raw: str, trusted_domains: list[str] | None = None) -> Report:
    headers, body = load_email(raw)
    report = Report(
        sender=domain_of(headers.get("from", "")) and
        ADDR_RE.search(headers.get("from", "")).group(0),
        sender_domain=domain_of(headers.get("from", "")),
        recipient=headers.get("to", ""),
        subject=headers.get("subject", ""),
    )
    trusted = [registered_part(d) for d in (trusted_domains or [])]

    check_typosquat(report, trusted)
    check_links(report, body)
    check_language(report, f"{report.subject}\n{body}")
    check_role_mismatch(report, body)
    check_authentication(report, headers)
    return report


def print_report(report: Report) -> None:
    line = "=" * 64
    print(line)
    print(" PHISHING EMAIL ANALYSIS REPORT")
    print(line)
    print(f" From    : {report.sender}")
    print(f" To      : {report.recipient}")
    print(f" Subject : {report.subject}")
    print(f" Links   : {len(report.urls)}")
    for url in report.urls:
        print(f"           - {url}")
    print("-" * 64)
    if report.findings:
        print(" Findings:")
        for f in report.findings:
            print(f"  [+{f.score:>2}] {f.category:<15} {f.detail}")
    else:
        print(" No indicators found.")
    print("-" * 64)
    print(f" Risk score : {report.score}/100")
    print(f" Verdict    : {report.verdict}")
    print(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyse an email file for phishing indicators.")
    parser.add_argument("email_file", type=Path, help="Path to a .eml or .txt email")
    parser.add_argument("-t", "--trusted", nargs="*", default=[],
                        help="Trusted domains to compare against, e.g. wareville.thm")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    args = parser.parse_args(argv)

    if not args.email_file.is_file():
        print(f"Error: file not found: {args.email_file}", file=sys.stderr)
        return 1

    raw = args.email_file.read_text(encoding="utf-8", errors="replace")
    report = analyze(raw, args.trusted)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())

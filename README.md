# Phishing Email Analyzer

A Python command-line tool that triages suspicious emails the way a SOC analyst does: it checks the sender, links, language and authentication results, then gives a **risk score (0–100)** and a verdict.

I built it after investigating a phishing scenario in TryHackMe's Advent of Cyber, to automate the manual checks I was doing.

## What it detects

| Check | Example indicator | Why it matters |
|---|---|---|
| **Typosquatting** | `warevile.thm` vs `wareville.thm` | Lookalike domains impersonate trusted senders |
| **Link/sender mismatch** | Sender `warevile.thm`, link to `tbfc-holiday-2026.thm` | Real organisations link to their own domains |
| **Raw-IP links, URL shorteners, high-abuse TLDs** | `http://192.168.1.5/login`, `bit.ly/...` | Used to hide where a link really goes |
| **Social-engineering language** | "before this Friday", "collect your gift", "confirm your…" | Urgency, reward lures and credential requests |
| **Role mismatch** | Signed "HR Team" but sent from `townhall@` | Inconsistent sender identity |
| **SPF / DKIM / DMARC** | `spf=fail`, `dmarc=fail` | Email authentication failures |

## Usage

Requires Python 3.9+. No external libraries are needed.

```bash
python3 phish_analyzer.py samples/wareville_phish.eml --trusted wareville.thm
```

```
 Findings:
  [+40] typosquat       Sender domain 'warevile.thm' is 1 character(s) away from trusted domain 'wareville.thm'
  [+25] link_mismatch   Link domain 'tbfc-holiday-2026.thm' does not match sender domain 'warevile.thm'
  [+10] urgency         Urgency language found: before this friday
  [+15] credential      Credential language found: confirm your, click the link
  [+30] auth_fail       DMARC result: fail
  ...
 Risk score : 100/100
 Verdict    : HIGH RISK - likely phishing
```

Get JSON output, e.g. to feed into a SIEM or ticketing system:

```bash
python3 phish_analyzer.py samples/wareville_phish.eml -t wareville.thm --json
```

To analyse a real email, save it as `.eml` (in Gmail: ⋮ → *Download message*) and pass the file path.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

## How it works

1. Parses the email with Python's `email` module (headers and plain-text/HTML body).
2. Measures how close the sender domain is to trusted domains using **Levenshtein edit distance**. A distance of 1–2 flags a lookalike.
3. Extracts every URL with a regular expression and compares each link's domain with the sender's.
4. Scans the subject and body for urgency, reward and credential-harvesting phrases.
5. Reads the `Authentication-Results` header for SPF, DKIM and DMARC failures.
6. Adds weighted points for each finding, giving a score capped at 100. A score of 60 or more is **HIGH**, 30 or more is **MEDIUM**, and anything lower is **LOW**.

## Skills demonstrated

Python (regex, dataclasses, argparse, unit testing) · email header analysis · phishing indicators of compromise · SPF/DKIM/DMARC · risk scoring · SOC triage workflow

## Limitations and next steps

- Uses simple keyword matching. A real tool would add ML or threat-intelligence lookups (e.g. the VirusTotal API).
- The domain parsing is approximate for multi-part suffixes like `.co.uk`.
- Next ideas: check attachment hashes, look up domain age with WHOIS, and decode HTML link text vs `href` mismatches.

## Disclaimer

This is for educational and defensive use. The sample emails are fictional training scenarios.

#!/usr/bin/env python3
"""
Phishing Email Analyzer
========================
SOC Automation Tool - Part of the Phishing Email Analysis Lab

Purpose:
    Analyzes email files (.eml) for phishing indicators by examining
    email headers, authentication results, embedded URLs/domains,
    attachments, and social engineering tactics. Produces a structured
    analysis report suitable for SOC documentation.

SOC Use Case:
    When a user reports a suspicious email, SOC Tier 1 analysts need
    to quickly determine if it's phishing by checking headers, URLs,
    and indicators. This script automates that triage workflow.

Usage:
    python3 phishing_email_analyzer.py --file email.eml
    python3 phishing_email_analyzer.py --dir sample_emails/
    python3 phishing_email_analyzer.py --demo

Author: Janaki Meenakshi Sundaram
Project: Phishing Email Analysis Lab
"""

import email
import email.policy
import re
import os
import sys
import json
import hashlib
import argparse
from datetime import datetime
from email import policy
from collections import defaultdict, OrderedDict
from urllib.parse import urlparse, unquote


# ─── ANSI Colors ─────────────────────────────────────────────
class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# ─── Configuration ───────────────────────────────────────────
REPORT_DIR = "reports"

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq",   # Free TLDs
    ".xyz", ".top", ".club", ".icu",      # Cheap TLDs
    ".buzz", ".work", ".click", ".link",  # Suspicious TLDs
    ".cam", ".rest", ".monster",
}

# Known legitimate domains for brand impersonation detection
BRAND_DOMAINS = {
    "paypal": ["paypal.com", "paypal.co.uk", "paypal.me"],
    "microsoft": ["microsoft.com", "outlook.com", "office.com", "live.com", "office365.com"],
    "google": ["google.com", "gmail.com", "googleapis.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "aws.amazon.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "netflix": ["netflix.com"],
    "bank of america": ["bankofamerica.com", "bofa.com"],
    "chase": ["chase.com", "jpmorganchase.com"],
    "wells fargo": ["wellsfargo.com", "wf.com"],
    "dhl": ["dhl.com", "dhl.de"],
}

# Phishing keywords in subjects
URGENCY_KEYWORDS = [
    "urgent", "immediately", "action required", "suspended",
    "limited", "verify", "confirm", "expire", "locked",
    "unauthorized", "unusual activity", "security alert",
    "final notice", "overdue", "past due", "wire transfer",
    "confidential", "do not share",
]

# Suspicious attachment extensions
DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif",  # Executables
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh",   # Scripts
    ".ps1", ".psm1",                                    # PowerShell
    ".xlsm", ".docm", ".pptm",                         # Macro-enabled Office
    ".hta", ".cpl", ".msi", ".dll",                    # Other risky
    ".iso", ".img",                                     # Disc images
    ".zip", ".rar", ".7z", ".tar.gz",                  # Archives (may contain malware)
}

# Free email providers commonly used in phishing Reply-To
FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "protonmail.com", "proton.me", "tutanota.com", "aol.com",
    "mail.com", "yandex.com", "zoho.com",
}


# ═══════════════════════════════════════════════════════════
# EMAIL PARSING
# ═══════════════════════════════════════════════════════════

def parse_email_file(filepath):
    """Parse an .eml file and return the email message object."""
    try:
        with open(filepath, "rb") as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
        return msg
    except Exception as e:
        print(f"  {C.RED}[!] Error parsing {filepath}: {e}{C.RESET}")
        return None


def extract_headers(msg):
    """Extract key email headers for analysis."""
    headers = OrderedDict()

    # Core headers
    headers["from"] = msg.get("From", "")
    headers["to"] = msg.get("To", "")
    headers["subject"] = msg.get("Subject", "")
    headers["date"] = msg.get("Date", "")
    headers["message_id"] = msg.get("Message-ID", "")
    headers["reply_to"] = msg.get("Reply-To", "")
    headers["return_path"] = msg.get("Return-Path", "")
    headers["x_mailer"] = msg.get("X-Mailer", "")
    headers["x_priority"] = msg.get("X-Priority", "")
    headers["content_type"] = msg.get("Content-Type", "")
    headers["mime_version"] = msg.get("MIME-Version", "")

    # Received chain (traces the email path)
    received_headers = msg.get_all("Received", [])
    headers["received_chain"] = received_headers

    # Authentication headers
    headers["received_spf"] = msg.get("Received-SPF", "")
    headers["authentication_results"] = msg.get("Authentication-Results", "")
    headers["dkim_signature"] = msg.get("DKIM-Signature", "")

    return headers


def extract_email_address(header_value):
    """Extract email address from a header value like 'Name <email@domain.com>'."""
    match = re.search(r'<([^>]+)>', header_value)
    if match:
        return match.group(1).lower()
    # Try bare email
    match = re.search(r'[\w.+-]+@[\w.-]+\.\w+', header_value)
    if match:
        return match.group(0).lower()
    return header_value.lower().strip()


def extract_display_name(header_value):
    """Extract display name from email header."""
    match = re.match(r'"?([^"<]+)"?\s*<', header_value)
    if match:
        return match.group(1).strip()
    return ""


def get_email_body(msg):
    """Extract the email body (text and HTML parts)."""
    text_body = ""
    html_body = ""

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))

            if "attachment" in content_disposition:
                continue

            try:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    decoded = payload.decode(charset, errors="replace")
                    if content_type == "text/plain":
                        text_body = decoded
                    elif content_type == "text/html":
                        html_body = decoded
            except Exception:
                continue
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="replace")
                if msg.get_content_type() == "text/html":
                    html_body = decoded
                else:
                    text_body = decoded
        except Exception:
            pass

    return text_body, html_body


def extract_attachments(msg):
    """Extract attachment information from the email."""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            if "attachment" in content_disposition:
                filename = part.get_filename() or "unknown"
                content_type = part.get_content_type()
                payload = part.get_payload(decode=True)
                size = len(payload) if payload else 0

                # Calculate hash of attachment
                file_hash = ""
                if payload:
                    file_hash = hashlib.sha256(payload).hexdigest()

                # Check extension
                _, ext = os.path.splitext(filename.lower())
                is_dangerous = ext in DANGEROUS_EXTENSIONS

                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "size": size,
                    "sha256": file_hash,
                    "extension": ext,
                    "is_dangerous": is_dangerous,
                })

    return attachments


# ═══════════════════════════════════════════════════════════
# IoC EXTRACTION
# ═══════════════════════════════════════════════════════════

def extract_urls(text_body, html_body):
    """Extract all URLs from email body."""
    urls = set()

    # URL pattern
    url_pattern = re.compile(
        r'https?://[^\s<>"\')\]]+',
        re.IGNORECASE
    )

    # From text body
    for match in url_pattern.finditer(text_body):
        url = match.group(0).rstrip('.,;:!?)')
        urls.add(url)

    # From HTML body - href attributes
    href_pattern = re.compile(r'href\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
    for match in href_pattern.finditer(html_body):
        url = match.group(1)
        if url.startswith("http"):
            urls.add(url)

    # From HTML body - plain URLs
    for match in url_pattern.finditer(html_body):
        url = match.group(0).rstrip('.,;:!?)')
        urls.add(url)

    return list(urls)


def extract_domains_from_urls(urls):
    """Extract unique domains from URL list."""
    domains = set()
    for url in urls:
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if domain:
                # Remove port number if present
                domain = domain.split(":")[0]
                domains.add(domain)
        except Exception:
            continue
    return list(domains)


def extract_ip_addresses(text):
    """Extract IP addresses from text."""
    ip_pattern = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
    ips = set()
    for match in ip_pattern.finditer(text):
        ip = match.group(1)
        # Basic validation
        octets = ip.split(".")
        if all(0 <= int(o) <= 255 for o in octets):
            ips.add(ip)
    return list(ips)


def extract_email_addresses(text):
    """Extract email addresses from text."""
    email_pattern = re.compile(r'[\w.+-]+@[\w.-]+\.\w{2,}')
    emails = set()
    for match in email_pattern.finditer(text):
        emails.add(match.group(0).lower())
    return list(emails)


# ═══════════════════════════════════════════════════════════
# ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════

def analyze_authentication(headers):
    """Analyze SPF, DKIM, and DMARC results."""
    findings = []
    auth_results = headers.get("authentication_results", "").lower()
    spf_result = headers.get("received_spf", "").lower()

    # SPF Analysis
    if "spf=fail" in auth_results or "spf: fail" in spf_result or spf_result.startswith("fail"):
        findings.append({
            "check": "SPF Authentication",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": "SPF check failed — the sending server is NOT authorized to send email for this domain. This is a strong phishing indicator.",
        })
    elif "spf=softfail" in auth_results or "spf: softfail" in spf_result or spf_result.startswith("softfail"):
        findings.append({
            "check": "SPF Authentication",
            "result": "SOFTFAIL",
            "severity": "MEDIUM",
            "detail": "SPF returned softfail — the domain is transitioning and has not fully authorized the sender. Suspicious.",
        })
    elif "spf=pass" in auth_results or spf_result.startswith("pass"):
        findings.append({
            "check": "SPF Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "SPF passed — the sender is authorized. However, this alone doesn't guarantee legitimacy.",
        })
    elif "spf=none" in auth_results or spf_result.startswith("none") or "does not have spf" in spf_result:
        findings.append({
            "check": "SPF Authentication",
            "result": "NONE",
            "severity": "MEDIUM",
            "detail": "No SPF record found for the sending domain. Legitimate organizations typically have SPF configured.",
        })

    # DKIM Analysis
    if "dkim=fail" in auth_results:
        findings.append({
            "check": "DKIM Authentication",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": "DKIM signature verification failed — the email may have been modified in transit or forged.",
        })
    elif "dkim=pass" in auth_results:
        findings.append({
            "check": "DKIM Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "DKIM signature verified. Email content has not been tampered with in transit.",
        })
    elif "dkim=none" in auth_results:
        findings.append({
            "check": "DKIM Authentication",
            "result": "NONE",
            "severity": "LOW",
            "detail": "No DKIM signature present. Many legitimate senders use DKIM, but not all.",
        })

    # DMARC Analysis
    if "dmarc=fail" in auth_results:
        findings.append({
            "check": "DMARC Authentication",
            "result": "FAIL",
            "severity": "HIGH",
            "detail": "DMARC check failed — the email does not pass the domain's authentication policy. Strong phishing indicator.",
        })
    elif "dmarc=pass" in auth_results:
        findings.append({
            "check": "DMARC Authentication",
            "result": "PASS",
            "severity": "INFO",
            "detail": "DMARC passed — email aligns with the domain's authentication policy.",
        })

    return findings


def analyze_sender(headers):
    """Analyze sender information for suspicious patterns."""
    findings = []
    from_header = headers.get("from", "")
    reply_to = headers.get("reply_to", "")
    return_path = headers.get("return_path", "")

    from_email = extract_email_address(from_header)
    from_name = extract_display_name(from_header)
    from_domain = from_email.split("@")[1] if "@" in from_email else ""

    # Check Reply-To mismatch
    if reply_to:
        reply_email = extract_email_address(reply_to)
        reply_domain = reply_email.split("@")[1] if "@" in reply_email else ""

        if reply_domain and from_domain and reply_domain != from_domain:
            findings.append({
                "check": "Reply-To Mismatch",
                "result": "SUSPICIOUS",
                "severity": "HIGH",
                "detail": f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain}). "
                         f"Replies will go to {reply_email} instead of the apparent sender. "
                         f"This is a common phishing tactic to collect responses.",
            })

        if reply_domain in FREE_EMAIL_PROVIDERS:
            findings.append({
                "check": "Reply-To Free Email Provider",
                "result": "SUSPICIOUS",
                "severity": "MEDIUM",
                "detail": f"Reply-To uses a free email provider ({reply_domain}). "
                         f"Legitimate organizations typically use corporate email addresses.",
            })

    # Check for brand impersonation in display name
    for brand, legit_domains in BRAND_DOMAINS.items():
        if brand.lower() in from_name.lower():
            if from_domain not in legit_domains:
                findings.append({
                    "check": "Brand Impersonation",
                    "result": "SUSPICIOUS",
                    "severity": "CRITICAL",
                    "detail": f"Display name mentions '{brand}' but email comes from '{from_domain}' "
                             f"which is NOT a legitimate {brand} domain. "
                             f"Legitimate domains: {', '.join(legit_domains[:3])}.",
                })
                break

    # Check for suspicious TLD in sender domain
    for tld in SUSPICIOUS_TLDS:
        if from_domain.endswith(tld):
            findings.append({
                "check": "Suspicious Sender TLD",
                "result": "SUSPICIOUS",
                "severity": "MEDIUM",
                "detail": f"Sender domain uses '{tld}' TLD, which is commonly used in phishing "
                         f"due to free or very cheap registration.",
            })
            break

    # Check for typosquatting in sender domain (number substitution)
    typosquat_patterns = [
        (r'paypa1', 'paypal'), (r'amaz0n', 'amazon'), (r'g00gle', 'google'),
        (r'micros0ft', 'microsoft'), (r'app1e', 'apple'), (r'faceb00k', 'facebook'),
        (r'netf1ix', 'netflix'),
    ]
    for pattern, brand in typosquat_patterns:
        if re.search(pattern, from_domain, re.IGNORECASE):
            findings.append({
                "check": "Typosquatting Detection",
                "result": "SUSPICIOUS",
                "severity": "CRITICAL",
                "detail": f"Sender domain appears to be a typosquatting attempt impersonating {brand}. "
                         f"The domain '{from_domain}' uses character substitution to mimic the legitimate brand.",
            })
            break

    return findings, {
        "from_email": from_email,
        "from_name": from_name,
        "from_domain": from_domain,
        "reply_to": extract_email_address(reply_to) if reply_to else "",
    }


def analyze_routing(headers):
    """Analyze the Received headers to trace the email path."""
    findings = []
    received = headers.get("received_chain", [])
    hops = []

    for i, header in enumerate(received):
        hop_info = {"raw": header, "hop": len(received) - i}

        # Extract IP
        ip_match = re.search(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]', header)
        if ip_match:
            hop_info["ip"] = ip_match.group(1)

        # Extract server name
        from_match = re.search(r'from\s+([\w.-]+)', header)
        if from_match:
            hop_info["server"] = from_match.group(1)

        # Extract timestamp
        time_match = re.search(r';\s*(.+?)$', header, re.MULTILINE)
        if time_match:
            hop_info["timestamp"] = time_match.group(1).strip()

        hops.append(hop_info)

    # Check for suspicious patterns in routing
    for hop in hops:
        ip = hop.get("ip", "")
        server = hop.get("server", "")

        # Check for internal IPs in the chain (indicates compromised internal mail)
        if ip and (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.")):
            if "localhost" not in server:
                findings.append({
                    "check": "Internal IP in Routing",
                    "result": "NOTED",
                    "severity": "LOW",
                    "detail": f"Internal IP {ip} found in the routing chain at hop {hop.get('hop', '?')}. "
                             f"This may indicate the email originated from a compromised internal system.",
                })

    return findings, hops


def analyze_subject(headers):
    """Analyze the email subject for phishing indicators."""
    findings = []
    subject = headers.get("subject", "").lower()

    # Check urgency keywords
    found_keywords = []
    for kw in URGENCY_KEYWORDS:
        if kw in subject:
            found_keywords.append(kw)

    if found_keywords:
        severity = "HIGH" if len(found_keywords) >= 2 else "MEDIUM"
        findings.append({
            "check": "Urgency/Pressure Language",
            "result": "SUSPICIOUS",
            "severity": severity,
            "detail": f"Subject contains urgency keywords: {', '.join(found_keywords)}. "
                     f"Phishing emails commonly use urgency and fear to pressure victims into acting without thinking.",
        })

    # Check for RE:/FW: prefix without prior thread
    if subject.startswith("re:") or subject.startswith("fw:"):
        findings.append({
            "check": "Fake Reply/Forward",
            "result": "SUSPICIOUS",
            "severity": "LOW",
            "detail": "Subject starts with RE:/FW: prefix, potentially faking a prior conversation "
                     "to make the email appear more legitimate.",
        })

    # Check priority header
    priority = headers.get("x_priority", "")
    if priority and priority.strip() in ("1", "2"):
        findings.append({
            "check": "High Priority Flag",
            "result": "NOTED",
            "severity": "LOW",
            "detail": f"Email marked as high priority (X-Priority: {priority}). "
                     f"Phishing emails often set high priority to create urgency.",
        })

    return findings


def analyze_urls_in_email(urls, from_domain):
    """Analyze URLs found in the email body."""
    findings = []
    url_analysis = []

    for url in urls:
        analysis = {"url": url, "indicators": []}
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower().split(":")[0]
        except Exception:
            continue

        # Check suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                analysis["indicators"].append(f"Suspicious TLD: {tld}")
                break

        # Check for IP address URLs
        if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            analysis["indicators"].append("URL uses IP address instead of domain")

        # Check for brand impersonation in URL
        for brand, legit_domains in BRAND_DOMAINS.items():
            if brand.lower().replace(" ", "") in domain and domain not in legit_domains:
                analysis["indicators"].append(f"Possible {brand} brand impersonation in URL")
                break

        # Check for typosquatting
        typo_checks = [
            ("paypa1", "paypal"), ("amaz0n", "amazon"), ("micros0ft", "microsoft"),
            ("g00gle", "google"), ("app1e", "apple"),
        ]
        for pattern, brand in typo_checks:
            if pattern in domain:
                analysis["indicators"].append(f"Typosquatting: '{domain}' mimics {brand}")
                break

        # Check for suspicious paths
        suspicious_paths = ["login", "verify", "secure", "account", "confirm", "update", "auth"]
        path_lower = parsed.path.lower()
        found_path_kw = [kw for kw in suspicious_paths if kw in path_lower]
        if found_path_kw:
            analysis["indicators"].append(f"Suspicious path keywords: {', '.join(found_path_kw)}")

        # Check URL length
        if len(url) > 150:
            analysis["indicators"].append(f"Very long URL ({len(url)} chars) — may be obfuscating destination")

        # Check for data exfiltration parameters
        if parsed.query:
            params = parsed.query.split("&")
            if len(params) >= 3:
                analysis["indicators"].append(f"Multiple URL parameters ({len(params)}) — may contain tracking/victim ID")

        url_analysis.append(analysis)

    # Generate consolidated URL findings
    malicious_urls = [u for u in url_analysis if u["indicators"]]
    if malicious_urls:
        indicators_text = "; ".join([
            f"URL: {u['url'][:80]}... → {', '.join(u['indicators'])}"
            for u in malicious_urls[:3]
        ])
        findings.append({
            "check": "Malicious URL Detection",
            "result": "SUSPICIOUS",
            "severity": "CRITICAL" if len(malicious_urls) >= 2 else "HIGH",
            "detail": f"Found {len(malicious_urls)} suspicious URL(s). {indicators_text}",
        })

    return findings, url_analysis


def analyze_attachments(attachments):
    """Analyze email attachments for threats."""
    findings = []

    for att in attachments:
        if att["is_dangerous"]:
            severity = "CRITICAL"
            if att["extension"] in {".xlsm", ".docm", ".pptm"}:
                detail = (f"Macro-enabled Office document: {att['filename']}. "
                         f"Macro-enabled documents are a primary malware delivery vector. "
                         f"NEVER enable macros in documents from untrusted sources.")
            elif att["extension"] in {".exe", ".bat", ".cmd", ".scr", ".com"}:
                detail = (f"Executable file: {att['filename']}. "
                         f"Executable attachments are almost always malicious in email context.")
            elif att["extension"] in {".js", ".vbs", ".ps1"}:
                detail = (f"Script file: {att['filename']}. "
                         f"Script attachments can execute code and download malware.")
            elif att["extension"] in {".zip", ".rar", ".7z"}:
                severity = "HIGH"
                detail = (f"Archive file: {att['filename']}. "
                         f"Archives may contain malware and can bypass email filters.")
            else:
                detail = f"Potentially dangerous file: {att['filename']} ({att['extension']})"

            findings.append({
                "check": "Dangerous Attachment",
                "result": "MALICIOUS",
                "severity": severity,
                "detail": detail,
                "sha256": att["sha256"],
            })

    return findings


def analyze_social_engineering(text_body, subject):
    """Detect social engineering tactics in the email body."""
    findings = []
    body_lower = text_body.lower()

    tactics = {
        "urgency": {
            "patterns": ["within 24 hours", "immediately", "as soon as possible",
                        "before end of business", "act now", "expires today",
                        "will be suspended", "will be permanently", "final notice"],
            "description": "Creates time pressure to prevent critical thinking",
        },
        "authority": {
            "patterns": ["ceo", "chief executive", "president", "director",
                        "security team", "it department", "paypal", "microsoft",
                        "your bank", "internal revenue", "federal"],
            "description": "Impersonates authority figures or trusted organizations",
        },
        "fear": {
            "patterns": ["suspended", "locked", "terminated", "unauthorized access",
                        "unusual activity", "compromised", "breach", "hacked",
                        "lose access", "permanently", "legal action"],
            "description": "Uses fear of loss or consequences to prompt action",
        },
        "secrecy": {
            "patterns": ["confidential", "do not discuss", "do not share",
                        "between us", "private matter", "keep this quiet",
                        "don't tell anyone", "not authorized to discuss"],
            "description": "Requests secrecy to prevent verification with others",
        },
        "financial_pressure": {
            "patterns": ["wire transfer", "payment overdue", "invoice attached",
                        "remit payment", "bank account", "routing number",
                        "gift card", "bitcoin", "cryptocurrency"],
            "description": "Involves financial transactions or payment requests",
        },
    }

    detected_tactics = {}
    for tactic_name, tactic_info in tactics.items():
        found = []
        for pattern in tactic_info["patterns"]:
            if pattern in body_lower or pattern in subject.lower():
                found.append(pattern)
        if found:
            detected_tactics[tactic_name] = {
                "found_patterns": found,
                "description": tactic_info["description"],
            }

    if detected_tactics:
        tactic_summary = ", ".join([
            f"{name.replace('_', ' ').title()} ({info['description']})"
            for name, info in detected_tactics.items()
        ])
        findings.append({
            "check": "Social Engineering Tactics",
            "result": "DETECTED",
            "severity": "HIGH" if len(detected_tactics) >= 3 else "MEDIUM",
            "detail": f"Detected {len(detected_tactics)} social engineering tactic(s): {tactic_summary}",
        })

    return findings, detected_tactics


def classify_phishing_type(all_findings, sender_info, attachments, se_tactics):
    """Classify the type of phishing based on analysis results."""
    from_domain = sender_info.get("from_domain", "")

    # Check for credential harvesting FIRST (URLs + brand impersonation is definitive)
    credential_indicators = 0
    for f in all_findings:
        if "Malicious URL" in f.get("check", ""):
            credential_indicators += 1
        if "Brand Impersonation" in f.get("check", ""):
            credential_indicators += 1
        if "Typosquatting" in f.get("check", ""):
            credential_indicators += 1
    if "urgency" in se_tactics:
        credential_indicators += 1
    if "fear" in se_tactics:
        credential_indicators += 1

    if credential_indicators >= 3:
        return {
            "type": "Credential Harvesting",
            "confidence": "HIGH",
            "description": "This is a credential harvesting phishing email designed to steal login "
                         "credentials by directing the victim to a fake login page that impersonates "
                         "a legitimate service.",
            "mitre_attack": "T1566.002 (Spearphishing Link)",
        }

    # Check for malware delivery (before BEC since attachments are definitive)
    dangerous_attachments = [a for a in attachments if a.get("is_dangerous")]
    if dangerous_attachments:
        return {
            "type": "Malware Delivery",
            "confidence": "HIGH",
            "description": "This email attempts to deliver malware through a dangerous attachment. "
                         "The attachment type is commonly used to execute malicious code on the victim's system.",
            "mitre_attack": "T1566.001 (Spearphishing Attachment)",
        }

    # Check for BEC (Business Email Compromise) — no URLs, no attachments, social engineering
    bec_indicators = 0
    if "secrecy" in se_tactics:
        bec_indicators += 1
    if "financial_pressure" in se_tactics:
        bec_indicators += 1
    if "authority" in se_tactics:
        bec_indicators += 1
    if not attachments and not any("Malicious URL" in f.get("check", "") for f in all_findings):
        bec_indicators += 1

    if bec_indicators >= 3:
        return {
            "type": "Business Email Compromise (BEC)",
            "confidence": "HIGH",
            "description": "This appears to be a BEC attack where the attacker impersonates an executive "
                         "or authority figure to trick employees into making financial transfers or sharing "
                         "sensitive data. BEC attacks caused over $2.7 billion in losses in 2022 (FBI IC3).",
            "mitre_attack": "T1534 (Internal Spearphishing)",
        }

    # Generic phishing
    return {
        "type": "Generic Phishing",
        "confidence": "MEDIUM",
        "description": "This email exhibits phishing characteristics but doesn't clearly fit "
                     "a specific phishing sub-type. Further investigation recommended.",
        "mitre_attack": "T1566 (Phishing)",
    }


# ═══════════════════════════════════════════════════════════
# RISK SCORING
# ═══════════════════════════════════════════════════════════

def calculate_risk_score(all_findings):
    """Calculate an overall risk score (0-100) for the email."""
    severity_weights = {
        "CRITICAL": 25,
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 3,
        "INFO": 0,
    }

    score = 0
    for f in all_findings:
        sev = f.get("severity", "INFO")
        score += severity_weights.get(sev, 0)

    # Cap at 100
    score = min(score, 100)

    if score >= 80:
        verdict = "MALICIOUS"
    elif score >= 50:
        verdict = "HIGHLY SUSPICIOUS"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    elif score >= 10:
        verdict = "POTENTIALLY SUSPICIOUS"
    else:
        verdict = "LIKELY LEGITIMATE"

    return score, verdict


# ═══════════════════════════════════════════════════════════
# REPORT GENERATION
# ═══════════════════════════════════════════════════════════

def generate_iocs(sender_info, urls, domains, attachments, received_hops):
    """Compile all Indicators of Compromise."""
    iocs = {
        "email_addresses": [],
        "domains": [],
        "urls": [],
        "ip_addresses": [],
        "file_hashes": [],
    }

    # Email addresses
    iocs["email_addresses"].append({
        "value": sender_info.get("from_email", ""),
        "type": "sender",
    })
    if sender_info.get("reply_to"):
        iocs["email_addresses"].append({
            "value": sender_info["reply_to"],
            "type": "reply-to",
        })

    # Domains
    for domain in domains:
        iocs["domains"].append({"value": domain, "source": "email_body"})
    if sender_info.get("from_domain"):
        iocs["domains"].append({"value": sender_info["from_domain"], "source": "sender"})

    # URLs
    for url in urls:
        iocs["urls"].append({"value": url, "source": "email_body"})

    # IP addresses from routing
    for hop in received_hops:
        if "ip" in hop:
            iocs["ip_addresses"].append({
                "value": hop["ip"],
                "source": f"received_header_hop_{hop.get('hop', '?')}",
            })

    # File hashes
    for att in attachments:
        if att.get("sha256"):
            iocs["file_hashes"].append({
                "value": att["sha256"],
                "algorithm": "SHA-256",
                "filename": att["filename"],
            })

    return iocs


def analyze_email(filepath):
    """Main analysis function — analyze a single email file."""
    msg = parse_email_file(filepath)
    if not msg:
        return None

    # Extract components
    headers = extract_headers(msg)
    text_body, html_body = get_email_body(msg)
    attachments = extract_attachments(msg)
    combined_text = text_body + " " + html_body

    # Run analyses
    all_findings = []

    auth_findings = analyze_authentication(headers)
    all_findings.extend(auth_findings)

    sender_findings, sender_info = analyze_sender(headers)
    all_findings.extend(sender_findings)

    routing_findings, received_hops = analyze_routing(headers)
    all_findings.extend(routing_findings)

    subject_findings = analyze_subject(headers)
    all_findings.extend(subject_findings)

    urls = extract_urls(text_body, html_body)
    domains = extract_domains_from_urls(urls)
    url_findings, url_analysis = analyze_urls_in_email(urls, sender_info.get("from_domain", ""))
    all_findings.extend(url_findings)

    attachment_findings = analyze_attachments(attachments)
    all_findings.extend(attachment_findings)

    se_findings, se_tactics = analyze_social_engineering(text_body, headers.get("subject", ""))
    all_findings.extend(se_findings)

    # Additional IoCs from body text
    body_ips = extract_ip_addresses(combined_text)
    body_emails = extract_email_addresses(combined_text)

    # Classify phishing type
    classification = classify_phishing_type(all_findings, sender_info, attachments, se_tactics)

    # Calculate risk score
    risk_score, verdict = calculate_risk_score(all_findings)

    # Compile IoCs
    iocs = generate_iocs(sender_info, urls, domains, attachments, received_hops)

    # Add body IPs and emails
    for ip in body_ips:
        # Avoid duplicates
        existing = [i["value"] for i in iocs["ip_addresses"]]
        if ip not in existing:
            iocs["ip_addresses"].append({"value": ip, "source": "email_body"})
    for em in body_emails:
        existing = [i["value"] for i in iocs["email_addresses"]]
        if em not in existing:
            iocs["email_addresses"].append({"value": em, "type": "body_reference"})

    return {
        "file": filepath,
        "analyzed_at": datetime.now().isoformat(),
        "headers": {
            "from": headers["from"],
            "to": headers["to"],
            "subject": headers["subject"],
            "date": headers["date"],
            "message_id": headers["message_id"],
            "reply_to": headers["reply_to"],
            "x_mailer": headers["x_mailer"],
        },
        "sender_info": sender_info,
        "classification": classification,
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": all_findings,
        "social_engineering_tactics": se_tactics,
        "urls_found": urls,
        "url_analysis": url_analysis,
        "domains_found": domains,
        "attachments": attachments,
        "iocs": iocs,
        "routing_hops": len(received_hops),
    }


# ═══════════════════════════════════════════════════════════
# CONSOLE OUTPUT
# ═══════════════════════════════════════════════════════════

def print_analysis(result):
    """Print formatted analysis results to console."""
    sev_colors = {
        "CRITICAL": C.RED, "HIGH": C.YELLOW,
        "MEDIUM": C.CYAN, "LOW": C.BLUE,
        "INFO": C.DIM,
    }
    verdict_colors = {
        "MALICIOUS": C.RED, "HIGHLY SUSPICIOUS": C.RED,
        "SUSPICIOUS": C.YELLOW, "POTENTIALLY SUSPICIOUS": C.CYAN,
        "LIKELY LEGITIMATE": C.GREEN,
    }

    print(f"\n{'=' * 72}")
    print(f"  {C.BOLD}PHISHING EMAIL ANALYSIS REPORT{C.RESET}")
    print(f"{'=' * 72}")

    print(f"\n  {C.BOLD}Email Details:{C.RESET}")
    print(f"    From:    {result['headers']['from']}")
    print(f"    To:      {result['headers']['to']}")
    print(f"    Subject: {result['headers']['subject']}")
    print(f"    Date:    {result['headers']['date']}")
    if result["headers"]["reply_to"]:
        print(f"    Reply-To: {C.YELLOW}{result['headers']['reply_to']}{C.RESET}")
    print(f"    File:    {result['file']}")

    # Verdict
    v_color = verdict_colors.get(result["verdict"], "")
    print(f"\n  {C.BOLD}── Verdict ──{C.RESET}")
    print(f"    Risk Score: {v_color}{result['risk_score']}/100{C.RESET}")
    print(f"    Verdict:    {v_color}{C.BOLD}{result['verdict']}{C.RESET}")

    cls = result["classification"]
    print(f"    Type:       {cls['type']} (Confidence: {cls['confidence']})")
    print(f"    MITRE ATT&CK: {cls['mitre_attack']}")
    print(f"    Description: {cls['description'][:120]}")

    # Authentication
    auth_findings = [f for f in result["findings"] if "Authentication" in f.get("check", "")]
    if auth_findings:
        print(f"\n  {C.BOLD}── Email Authentication ──{C.RESET}")
        for f in auth_findings:
            color = sev_colors.get(f["severity"], "")
            icon = "✓" if f["result"] == "PASS" else "✗" if f["result"] in ("FAIL",) else "?"
            print(f"    {color}{icon} {f['check']}: {f['result']}{C.RESET}")

    # Findings
    non_auth = [f for f in result["findings"] if "Authentication" not in f.get("check", "")]
    if non_auth:
        print(f"\n  {C.BOLD}── Findings ({len(non_auth)}) ──{C.RESET}")
        for i, f in enumerate(non_auth, 1):
            color = sev_colors.get(f["severity"], "")
            print(f"\n    [{i}] {color}[{f['severity']}]{C.RESET} {f['check']}")
            # Wrap detail text
            detail = f["detail"]
            while len(detail) > 80:
                split_pos = detail.rfind(" ", 0, 80)
                if split_pos == -1:
                    split_pos = 80
                print(f"        {detail[:split_pos]}")
                detail = detail[split_pos:].lstrip()
            if detail:
                print(f"        {detail}")

    # Social Engineering
    if result["social_engineering_tactics"]:
        print(f"\n  {C.BOLD}── Social Engineering Tactics ──{C.RESET}")
        for tactic, info in result["social_engineering_tactics"].items():
            name = tactic.replace("_", " ").title()
            print(f"    {C.YELLOW}▸ {name}{C.RESET}: {info['description']}")
            print(f"      Indicators: {', '.join(info['found_patterns'][:5])}")

    # URLs
    if result["urls_found"]:
        print(f"\n  {C.BOLD}── URLs Found ({len(result['urls_found'])}) ──{C.RESET}")
        for ua in result["url_analysis"]:
            url_display = ua["url"][:90] + "..." if len(ua["url"]) > 90 else ua["url"]
            if ua["indicators"]:
                print(f"    {C.RED}✗{C.RESET} {url_display}")
                for ind in ua["indicators"]:
                    print(f"      → {C.YELLOW}{ind}{C.RESET}")
            else:
                print(f"    {C.DIM}  {url_display}{C.RESET}")

    # Attachments
    if result["attachments"]:
        print(f"\n  {C.BOLD}── Attachments ({len(result['attachments'])}) ──{C.RESET}")
        for att in result["attachments"]:
            color = C.RED if att["is_dangerous"] else C.GREEN
            icon = "⚠" if att["is_dangerous"] else "✓"
            print(f"    {color}{icon} {att['filename']}{C.RESET}")
            print(f"      Type: {att['content_type']} | Size: {att['size']} bytes")
            if att["sha256"]:
                print(f"      SHA-256: {att['sha256'][:32]}...")

    # IoCs
    iocs = result["iocs"]
    total_iocs = (len(iocs["email_addresses"]) + len(iocs["domains"]) +
                  len(iocs["urls"]) + len(iocs["ip_addresses"]) + len(iocs["file_hashes"]))
    print(f"\n  {C.BOLD}── Indicators of Compromise ({total_iocs}) ──{C.RESET}")
    if iocs["email_addresses"]:
        print(f"    Email Addresses: {', '.join(i['value'] for i in iocs['email_addresses'][:5])}")
    if iocs["domains"]:
        print(f"    Domains: {', '.join(i['value'] for i in iocs['domains'][:5])}")
    if iocs["ip_addresses"]:
        print(f"    IP Addresses: {', '.join(i['value'] for i in iocs['ip_addresses'][:5])}")
    if iocs["file_hashes"]:
        print(f"    File Hashes: {', '.join(i['value'][:16] + '...' for i in iocs['file_hashes'])}")

    # Recommended actions
    print(f"\n  {C.BOLD}── Recommended Actions ──{C.RESET}")
    if result["risk_score"] >= 50:
        print(f"    {C.RED}1. Block sender domain in email gateway{C.RESET}")
        print(f"    {C.RED}2. Add extracted IoCs to blocklists{C.RESET}")
        print(f"    {C.RED}3. Search for similar emails in the organization{C.RESET}")
        if result["urls_found"]:
            print(f"    {C.RED}4. Block identified URLs in web proxy{C.RESET}")
            print(f"    {C.YELLOW}5. Check if any users clicked the links (web proxy logs){C.RESET}")
        if result["attachments"]:
            print(f"    {C.RED}4. Submit attachment hashes to VirusTotal for analysis{C.RESET}")
            print(f"    {C.YELLOW}5. Check if any users opened the attachment (EDR logs){C.RESET}")
    else:
        print(f"    {C.GREEN}1. Monitor for additional similar emails{C.RESET}")
        print(f"    {C.GREEN}2. Verify with sender if the email seems unexpected{C.RESET}")

    print(f"\n{'=' * 72}\n")


def save_json_report(result, filename):
    """Save analysis result as JSON."""
    os.makedirs(REPORT_DIR, exist_ok=True)
    filepath = os.path.join(REPORT_DIR, filename)
    with open(filepath, "w") as f:
        json.dump(result, f, indent=2, default=str)
    return filepath


def save_ioc_report(all_results):
    """Save consolidated IoC report from all analyzed emails."""
    os.makedirs(REPORT_DIR, exist_ok=True)

    all_iocs = {
        "email_addresses": [],
        "domains": [],
        "urls": [],
        "ip_addresses": [],
        "file_hashes": [],
    }
    seen = set()

    for result in all_results:
        iocs = result.get("iocs", {})
        for category in all_iocs:
            for ioc in iocs.get(category, []):
                val = ioc.get("value", "")
                if val and val not in seen:
                    seen.add(val)
                    ioc["source_email"] = os.path.basename(result.get("file", ""))
                    all_iocs[category].append(ioc)

    filepath = os.path.join(REPORT_DIR, "consolidated_iocs.json")
    with open(filepath, "w") as f:
        json.dump(all_iocs, f, indent=2)

    # Also save as simple text lists for easy use
    txt_path = os.path.join(REPORT_DIR, "ioc_list.txt")
    with open(txt_path, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("  CONSOLIDATED INDICATORS OF COMPROMISE\n")
        f.write(f"  Generated: {datetime.now().isoformat()}\n")
        f.write(f"  Emails Analyzed: {len(all_results)}\n")
        f.write("=" * 60 + "\n\n")

        for category, iocs in all_iocs.items():
            if iocs:
                f.write(f"\n  --- {category.upper().replace('_', ' ')} ---\n")
                for ioc in iocs:
                    f.write(f"    {ioc['value']}")
                    if ioc.get("source_email"):
                        f.write(f"  (from: {ioc['source_email']})")
                    f.write("\n")

        f.write("\n" + "=" * 60 + "\n")

    return filepath, txt_path


# ═══════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Phishing Email Analyzer - Analyze .eml files for phishing indicators",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 phishing_email_analyzer.py --demo\n"
            "  python3 phishing_email_analyzer.py --file suspicious.eml\n"
            "  python3 phishing_email_analyzer.py --dir sample_emails/\n"
        )
    )
    parser.add_argument("--file", metavar="EML_FILE", help="Analyze a single .eml file")
    parser.add_argument("--dir", metavar="DIR", help="Analyze all .eml files in a directory")
    parser.add_argument("--demo", action="store_true", help="Run with sample phishing emails")

    args = parser.parse_args()

    print(f"\n{C.BLUE}")
    print("  ╔══════════════════════════════════════════════════╗")
    print("  ║       Phishing Email Analyzer                    ║")
    print("  ║       Phishing Email Analysis Lab                 ║")
    print("  ╚══════════════════════════════════════════════════╝")
    print(f"{C.RESET}")

    all_results = []

    if args.demo:
        # Use sample emails
        sample_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_emails")
        if not os.path.isdir(sample_dir):
            sample_dir = "sample_emails"
        if not os.path.isdir(sample_dir):
            print(f"  {C.RED}[!] Sample emails directory not found: {sample_dir}{C.RESET}")
            sys.exit(1)

        eml_files = sorted([
            os.path.join(sample_dir, f)
            for f in os.listdir(sample_dir) if f.endswith(".eml")
        ])
        if not eml_files:
            print(f"  {C.RED}[!] No .eml files found in: {sample_dir}{C.RESET}")
            sys.exit(1)

        print(f"  {C.CYAN}[*] Demo mode — analyzing {len(eml_files)} sample phishing email(s){C.RESET}")

    elif args.file:
        if not os.path.exists(args.file):
            print(f"  {C.RED}[!] File not found: {args.file}{C.RESET}")
            sys.exit(1)
        eml_files = [args.file]

    elif args.dir:
        if not os.path.isdir(args.dir):
            print(f"  {C.RED}[!] Directory not found: {args.dir}{C.RESET}")
            sys.exit(1)
        eml_files = sorted([
            os.path.join(args.dir, f)
            for f in os.listdir(args.dir) if f.endswith(".eml")
        ])
        if not eml_files:
            print(f"  {C.RED}[!] No .eml files found in: {args.dir}{C.RESET}")
            sys.exit(1)

    else:
        parser.print_help()
        sys.exit(1)

    # Analyze each email
    for eml_file in eml_files:
        print(f"\n  {C.CYAN}[*] Analyzing: {os.path.basename(eml_file)}{C.RESET}")
        result = analyze_email(eml_file)
        if result:
            all_results.append(result)
            print_analysis(result)

            # Save individual report
            basename = os.path.splitext(os.path.basename(eml_file))[0]
            json_file = save_json_report(result, f"{basename}_analysis.json")
            print(f"  {C.GREEN}[+] Report saved: {json_file}{C.RESET}")

    # Save consolidated IoC report
    if all_results:
        ioc_json, ioc_txt = save_ioc_report(all_results)
        print(f"\n  {C.GREEN}[+] Consolidated IoC report: {ioc_json}{C.RESET}")
        print(f"  {C.GREEN}[+] IoC text list: {ioc_txt}{C.RESET}")

        # Print summary
        print(f"\n{'=' * 72}")
        print(f"  {C.BOLD}ANALYSIS SUMMARY{C.RESET}")
        print(f"{'=' * 72}")
        print(f"  Emails Analyzed: {len(all_results)}")

        for r in all_results:
            v_color = C.RED if r["risk_score"] >= 50 else C.YELLOW if r["risk_score"] >= 25 else C.GREEN
            print(f"\n  {v_color}■{C.RESET} {os.path.basename(r['file'])}")
            print(f"    Verdict: {v_color}{r['verdict']}{C.RESET} (Score: {r['risk_score']}/100)")
            print(f"    Type: {r['classification']['type']}")
            print(f"    Findings: {len(r['findings'])}")

        print(f"\n{'=' * 72}\n")


if __name__ == "__main__":
    main()

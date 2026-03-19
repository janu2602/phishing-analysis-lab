## Overview
Automated phishing email analyzer that examines email headers,
checks SPF/DKIM/DMARC authentication, extracts URLs/domains/IPs,
detects dangerous attachments, identifies social engineering tactics,
classifies phishing type, and generates IoC reports.
 
## Phishing Types Analyzed
| Type | Sample | Key Indicators |
|------|--------|----------------|
| Credential Harvesting | PayPal impersonation | Typosquatted domain, fake login URLs |
| Malware Delivery | Fake invoice | Macro-enabled .xlsm attachment |
| Business Email Compromise | CEO impersonation | Wire transfer request, secrecy |
 
## Quick Start
```bash
# Analyze all samples
python3 phishing_email_analyzer.py --demo
 
# Analyze a single email
python3 phishing_email_analyzer.py --file suspicious.eml
 
# Analyze a directory
python3 phishing_email_analyzer.py --dir emails/
```
 
## Analysis Capabilities
- Email authentication (SPF, DKIM, DMARC)
- Sender analysis (Reply-To mismatch, brand impersonation, typosquatting)
- URL analysis (suspicious TLDs, phishing paths, tracking parameters)
- Attachment analysis (dangerous extensions, SHA-256 hashing)
- Social engineering detection (urgency, authority, fear, secrecy, financial)
- Phishing classification with MITRE ATT&CK mapping
- Risk scoring (0-100) with verdict
- IoC extraction and consolidated reporting
 
## Technologies
Python 3 (standard library only), email parsing, regex, MITRE ATT&CK

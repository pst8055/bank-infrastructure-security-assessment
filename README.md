# Infrastructure Security Assessment — BMC/IPMI Compromise Path

**Composite Risk Rating: CRITICAL | Hardware-Level Access via Shared Hosting**

Infrastructure security assessment of a financial institution's hosting environment, revealing a hardware-level (BMC/IPMI) compromise path affecting multiple banks on shared infrastructure. Discovered that exposed IPMI services on a managed hosting provider's network allow unauthenticated extraction of BMC credentials, enabling full server takeover — including bare-metal control of systems hosting banking applications.

---

## Scope

| Target | Description |
|--------|-------------|
| `targetbank.example.com` | Primary bank domain (WordPress + cPanel/WHM) |
| `10.0.0.1` | Mail/backend server (not behind WAF) — cPanel, WHM, MySQL, FTP exposed |
| `10.0.0.5` | Supermicro BMC/IPMI interface (port 623 + HTTPS) |
| `10.0.0.0/29` | Shared /29 subnet — multiple banks + BMC on same hosting provider |

## Key Findings

### CRITICAL

| # | Finding | Category |
|---|---------|----------|
| 1 | **IPMI 2.0 RAKP hash extraction** — password hashes retrievable without authentication (protocol design flaw) | Hardware Compromise |
| 2 | **BMC web interface exposed** — Supermicro login panel on public internet, no rate limiting | Hardware Compromise |
| 3 | **MySQL (3306) exposed to internet** — database port accessible on mail server | Data Exposure |
| 4 | **WHM/cPanel admin panels (2087/2083)** exposed to internet — root server management | Server Takeover |

### HIGH

| # | Finding | Category |
|---|---------|----------|
| 5 | **Multiple banks on single /29 subnet** — BMC compromise cascades to all co-hosted institutions | Concentration Risk |
| 6 | **PHP 5.6 in production** — EOL since 2018, no security patches for 7+ years | Outdated Software |
| 7 | **DMARC enforcement at 5%** — 95% of spoofed emails pass through unchecked | Email Security |
| 8 | **FTP (port 21) exposed** — cleartext credential transmission | Protocol Security |
| 9 | **WordPress xmlrpc.php enabled** — brute force and amplification vector | Web Security |
| 10 | **13+ financial institutions on single hosting provider** — systemic concentration risk | Sector Risk |

## BMC/IPMI Attack Chain

```
Phase 1: RECONNAISSANCE
  Port scan /29 subnet -> Discover BMC on .5 (port 623 UDP + 443 HTTPS)
  Identify: Supermicro X11 series, IPMI 2.0, ATEN firmware

Phase 2: UNAUTHENTICATED INFORMATION GATHERING
  IPMI Get Device ID (no auth) -> Firmware version, manufacturer, product ID
  IPMI Get Chassis Status (no auth) -> Power state, hardware health
  IPMI Get LAN Config (no auth) -> IP address, MAC, gateway, subnet
  IPMI Get User Access (no auth) -> User slot enumeration, privilege levels

Phase 3: CREDENTIAL EXTRACTION
  IPMI 2.0 RAKP protocol flaw -> Extract HMAC-SHA1 password hashes
  No authentication required -> Hash for every valid username
  Hashcat mode 7300 -> Offline cracking at GPU speed

Phase 4: BMC TAKEOVER
  BMC web login (no rate limit) -> Brute force with extracted intel
  Impact: iKVM remote console, virtual media, power control
  Cascade: Same hosting provider manages all co-hosted bank servers
```

## Assessment Methodology

- **Phase 1:** OSINT & passive reconnaissance (DNS, WHOIS, crt.sh, Shodan, breach databases)
- **Phase 2:** Infrastructure scanning (nmap, service enumeration, SSL analysis)
- **Phase 3:** IPMI/BMC assessment (7-test escalation suite, RAKP hash extraction, GUID analysis)
- **Phase 4:** Service-level testing (MySQL enumeration, BMC rate limit analysis, directory enumeration)
- **Phase 5:** Evidence documentation (22 evidence files, 4 screenshots, comprehensive OSINT report)

## Deliverables

| File | Description |
|------|-------------|
| [`reports/osint_assessment.md`](reports/osint_assessment.md) | Comprehensive OSINT report — DNS, infrastructure, hosting analysis |
| [`evidence/`](evidence/) | 22 evidence files — raw scan output, service banners, IPMI responses |
| [`screenshots/`](screenshots/) | 4 redacted screenshots — BMC panel, cPanel, WHM, Webmail |
| [`scripts/ipmi_escalation.py`](scripts/ipmi_escalation.py) | 7-test IPMI assessment suite (304 lines) |
| [`scripts/ipmi_hashdump.py`](scripts/ipmi_hashdump.py) | RAKP hash extractor with hashcat output (292 lines) |
| [`scripts/ipmi_rakp_targeted.py`](scripts/ipmi_rakp_targeted.py) | IPMI user enumeration via RAKP (154 lines) |
| [`scripts/ipmi_guid_extract.py`](scripts/ipmi_guid_extract.py) | BMC GUID extraction and analysis (113 lines) |
| [`scripts/mysql_smart_brute.py`](scripts/mysql_smart_brute.py) | Intelligence-driven MySQL brute force (249 lines) |
| [`scripts/mysql_targeted_brute.py`](scripts/mysql_targeted_brute.py) | Weak account targeting for MySQL (251 lines) |
| [`scripts/bmc_brute.py`](scripts/bmc_brute.py) | BMC web login brute force (124 lines) |
| [`scripts/bmc_ratelimit_test.py`](scripts/bmc_ratelimit_test.py) | Rate limit analysis for BMC interface (121 lines) |

## Anonymization Notice

All organization names, domain names, IP addresses, and URLs in this repository have been anonymized. **"Target Bank" is a placeholder name** — it does not represent a real entity. All IPs use RFC 1918 ranges (`10.0.0.x`) and domains use `example.com`. The actual target was disclosed only during responsible disclosure. No real bank names appear in this repository.

All personally identifiable information (names, emails, phone numbers), hosting provider details, and hardware-identifying information (MAC addresses, system GUIDs) have been replaced with placeholders.

---

> **Disclaimer:** This assessment was conducted as part of authorized security research. See [DISCLAIMER.md](DISCLAIMER.md) for full legal notice. Reproducing these techniques against any system without authorization is illegal.

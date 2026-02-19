# Comprehensive OSINT Report: Target Bank S.C. (Target Bank)
**Date:** 2026-02-12
**Target:** targetbank.example.com / Target Bank S.C.
**Classification:** Threat Intelligence / Security Assessment

---

## 1. Target Overview

| Field | Detail |
|---|---|
| **Legal Name** | Target Bank S.C. (rebranded to Target Bank S.C.) |
| **Headquarters** | Addis Ababa, Ethiopia |
| **Founded** | 2011 |
| **Employees** | 501-1,000 |
| **Primary Domain** | targetbank.example.com |
| **Internet Banking** | targetbank-ib.example.com |
| **Services** | Retail banking, credit, e-banking, money transfer, forex |

---

## 2. Domain & DNS Intelligence

### WHOIS
| Field | Detail |
|---|---|
| **Registrar** | PDR Ltd. (PublicDomainRegistry.com) |
| **Created** | 2012-04-18 |
| **Expires** | 2026-04-18 |
| **Registrant** | [HOSTING_MSP], Victoria, Australia |
| **Admin Email** | [REDACTED] |
| **Name Servers** | ns1.vps.hostingmsp.example.com, ns2.vps.hostingmsp.example.com |
| **DNSSEC** | **UNSIGNED** (No DNSSEC protection) |

### DNS Records
| Record | Value |
|---|---|
| **A** | 10.0.2.1, 10.0.2.2 (Imperva CDN/WAF) |
| **MX** | mail.targetbank.example.com -> 10.0.0.1 |
| **SPF** | `v=spf1 +a +mx +ip4:10.0.0.1 +ip4:10.0.0.9 +ip4:10.0.0.10 -all` |
| **DMARC** | `v=DMARC1;p=quarantine;sp=quarantine;pct=5` |
| **DKIM** | Present (RSA key configured) |

### Subdomains Discovered (DNS Bruteforce)
All resolving to **10.0.0.1** (mail/backend server):
- `mail.targetbank.example.com`
- `webmail.targetbank.example.com` - **Webmail Login panel exposed**
- `portal.targetbank.example.com` - **"ADB Website Management" admin panel exposed**
- `api.targetbank.example.com`
- `test.targetbank.example.com` - **Test environment exposed to internet**
- `cpanel.targetbank.example.com` - **cPanel exposed**
- `ftp.targetbank.example.com` - **FTP exposed**

---

## 3. Infrastructure Analysis

### Web Application (Main Site)
| Component | Detail |
|---|---|
| **WAF** | Imperva Incapsula (active, blocking automated requests) |
| **SSL Cert** | GlobalSign Atlas R3 DV TLS CA, valid until 2026-06-26 |
| **SSL SAN** | targetbank.example.com, www.targetbank.example.com, imperva.com |
| **CMS** | WordPress |
| **PHP Version** | **PHP 5.6 (END OF LIFE since 2018)** |

### WordPress Endpoints Accessible
All returning HTTP 200 (behind Imperva challenge):
- `/wp-login.php` - Login page
- `/wp-admin/` - Admin panel
- `/xmlrpc.php` - **XML-RPC enabled (brute force / DDoS vector)**
- `/wp-json/wp/v2/users` - **User enumeration API**
- `/readme.html` - Version disclosure
- `/wp-content/uploads/` - Uploaded documents accessible
- `/wp-content/downloads/` - Bank guides (Mobile Banking, ATM/POS) publicly accessible

### Mail/Backend Server (10.0.0.1) - NOT BEHIND WAF
| Component | Detail |
|---|---|
| **Web Server** | OpenResty/Nginx 1.27.1.1 |
| **Mail Server** | Exim 4.99.1 |
| **Control Panel** | cPanel/WHM |
| **Co-hosted** | Multiple other financial institutions on same IP |

### CRITICAL: Open Ports on Mail Server (10.0.0.1)
```
PORT     SERVICE          RISK
21       FTP              HIGH - Cleartext protocol, credential sniffing
25       SMTP             MEDIUM - Mail relay potential
80       HTTP             MEDIUM
143      IMAP             HIGH - Cleartext email access
443      HTTPS            LOW
465      SMTPS            LOW
587      Submission       LOW
993      IMAPS            LOW
995      POP3S            LOW
2082     cPanel           HIGH - Admin panel exposed
2083     cPanel SSL       HIGH - Admin panel exposed
2086     WHM              HIGH - Server management exposed
2087     WHM SSL          CRITICAL - Root server management exposed to internet
2095     Webmail          MEDIUM
2096     Webmail SSL      MEDIUM
3306     MySQL            CRITICAL - Database port exposed to internet
```

### Shodan Intelligence (10.0.0.1)
```json
{
  "cpes": ["cpe:/a:openresty:openresty:1.27.1.1", "cpe:/a:exim:exim:4.99.1"],
  "hostnames": ["vps.hostingmsp.example.com", "hostingmsp.example.com", "[CO-HOSTED_BANK].example.com"],
  "ports": [80, 443, 465, 995, 2082, 2083, 2087, 2095, 52230]
}
```

### Internet Banking Portal (targetbank-ib.example.com)
| Component | Detail |
|---|---|
| **WAF** | Imperva Incapsula (active) |
| **Security Headers** | HSTS, X-Frame-Options, CSP frame-ancestors, X-Content-Type-Options, Referrer-Policy |
| **CDN** | Imperva |

---

## 4. Email Security Assessment

| Control | Status | Risk |
|---|---|---|
| **SPF** | Configured with `-all` (hard fail) | LOW |
| **DKIM** | RSA key present | LOW |
| **DMARC** | `p=quarantine` but **pct=5** | **HIGH** - Only 5% of failing emails are quarantined, 95% pass through unchecked |
| **DNSSEC** | Not configured | **MEDIUM** - Vulnerable to DNS spoofing |

**DMARC at pct=5 is effectively useless** - an attacker can spoof @targetbank.example.com emails and 95% will be delivered without quarantine.

---

## 5. Hosting Provider Risk: [HOSTING_MSP]

**Single point of failure for Ethiopian banking sector.**

[HOSTING_MSP] (headquartered in Addis Ababa, Ethiopia, registered in Australia) hosts infrastructure for **13+ Ethiopian financial institutions**, including multiple commercial banks and the central bank. At least two other banks were confirmed co-hosted on the same IP address as the target.

**Risk:** A compromise of [HOSTING_MSP] infrastructure could cascade across the entire Ethiopian banking sector.

---

## 6. Exposed Documents & Data Leakage

Publicly accessible files found on targetbank.example.com:
- `Annual Report 2020-2021.pdf` - Contains financial data, organizational structure
- `Mbanking User Guide.pdf` - Mobile banking operational details
- `General ATM and POS User Guide.pdf` - ATM/POS infrastructure details

**Contact emails identified:**
- info@targetbank.example.com
- Various employee emails via business intelligence platforms (ZoomInfo, 6sense, Tomba)

---

## 7. Breach & Dark Web Search Results

| Source | Result |
|---|---|
| **Robin (Dark Web OSINT)** | No direct Target Bank mentions across 17 .onion search engines |
| **Have I Been Pwned** | No domain breach records found |
| **Pastebin/Paste sites** | No Target Bank credential dumps found |
| **GitHub** | No exposed credentials or configs found |
| **Twitter/X** | No breach disclosures found |
| **BreachForums/XSS/Exploit.in** | No listings found |
| **Telegram** | No leak channels found |
| **Stealer Logs (RedLine/Raccoon)** | No specific Target Bank logs found publicly |
| **Clearnet Leak Forums** | Most blocked by Fortinet DNS or require authentication |

---

## 8. Critical Findings Summary

### CRITICAL
1. **MySQL (3306) exposed to internet** on mail server 10.0.0.1 - Direct database attack vector
2. **WHM/cPanel admin panels (2087/2083)** exposed to internet - Root server management accessible

### HIGH
3. **PHP 5.6 in use** - End of life since December 2018, no security patches for 7+ years
4. **DMARC enforcement at 5%** - Email spoofing/phishing against bank customers is trivially easy
5. **FTP (port 21) exposed** - Cleartext credential transmission
6. **Test environment (test.targetbank.example.com)** exposed to internet
7. **WordPress xmlrpc.php enabled** - Brute force and amplification attack vector
8. **13+ Ethiopian banks on single hosting provider** - Systemic concentration risk
9. **Admin portal (portal.targetbank.example.com)** publicly accessible

### MEDIUM
10. **DNSSEC not configured** - DNS spoofing possible
11. **IMAP (143) cleartext** exposed
12. **Bank documents publicly indexed** - Information disclosure

---

## 9. Threat Context: Ethiopian Banking Sector

- Ethiopia ranked **#1 globally for malware detections** in 2024 (INTERPOL)
- **4,623 attacks on Ethiopian banks** in H1 2024 alone
- Commercial Bank of Ethiopia suffered a **$14M system glitch** in March 2024
- Primary threat vectors: **phishing, ransomware, DDoS, BEC, mobile fraud**
- African banks **rarely disclose breaches** publicly
- Ransomware groups increasingly using **double extortion** against African financial institutions

---

## 10. Recommendations & Next Steps

### Immediate Actions
1. **Block MySQL (3306) from internet access** - Restrict to localhost/internal IPs only
2. **Restrict WHM/cPanel access** - IP whitelist or VPN-only access
3. **Disable FTP** - Replace with SFTP
4. **Increase DMARC pct to 100** - `p=reject;pct=100` to prevent email spoofing
5. **Take test.targetbank.example.com offline** or restrict access

### Short-Term
6. **Upgrade PHP 5.6** to a supported version (8.2+)
7. **Disable WordPress xmlrpc.php**
8. **Restrict wp-json user enumeration**
9. **Enable DNSSEC**
10. **Audit [HOSTING_MSP] shared hosting** for cross-tenant isolation

### Investigation
11. **Check stealer log databases** (Hudson Rock, Flare, SpyCloud) for @targetbank.example.com credentials
12. **Monitor BreachForums, XSS.is, Exploit.in** with authenticated accounts for Target Bank mentions
13. **Submit domain to Have I Been Pwned** domain search for employee email exposure
14. **Check Wayback Machine** for historical site changes or exposed data

---

*Report generated using Robin OSINT Tool + multi-vector clearnet intelligence gathering*

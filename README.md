<div align="center">

# 🛡️ voidsec

**One toolkit for website, Android app, and network security checks.**

Defensive, passive checks with clear severity ratings and fix guidance — built for small businesses and indie developers who want to know where they stand.

[![Python](https://img.shields.io/badge/python-3.x-yellow)](#-requirements)
[![Platform](https://img.shields.io/badge/platform-Termux%20%7C%20Linux%20%7C%20Windows-blue)](#-install)
[![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-green)](#-requirements)

</div>

> ⚠️ **Authorized use only.** Only test websites, apps, and networks you own or have written permission to test. voidsec performs passive/defensive checks — no exploitation, no brute force, no payload injection.

---

## ✨ What it checks

### 🌐 `web` — Website security scan
- SSL certificate validity and expiry countdown
- Missing security headers (HSTS, CSP, X-Frame-Options, and more)
- Exposed sensitive files (`.env`, `.git/HEAD`, `backup.zip`, `wp-config.php`, …)
- Server / technology version leaks
- Cookie flags (Secure, HttpOnly, SameSite)

### 📱 `manifest` — AndroidManifest.xml audit
- Dangerous permissions (SMS, contacts, location, microphone, overlays, …)
- `android:debuggable` and `android:allowBackup` misconfigurations
- Cleartext (HTTP) traffic allowed
- Risky exported activities, services, receivers, providers
- Missing network security config

### 📡 `net` — Network diagnostics
- DNS resolution and ping latency
- HTTPS reachability and response time
- Common open ports, with warnings for risky exposures (FTP, Telnet, MySQL, RDP, PostgreSQL)

Every finding includes a **severity** (HIGH / MEDIUM / LOW) and a **fix** line, plus a summary count. Reports can be saved as JSON for clients or CI.

## 📋 Requirements

- Python 3
- No third-party packages — standard library only

## 🚀 Install

```bash
git clone https://github.com/talekarvishwa771-cpu/voidsec.git
cd voidsec
python3 voidsec.py --help
```

**Termux (Android):**

```bash
pkg install python git
git clone https://github.com/talekarvishwa771-cpu/voidsec.git
cd voidsec
python3 voidsec.py --help
```

## 🕹️ Usage

```bash
# Website scan (your site, or with the owner's permission)
python3 voidsec.py web https://example.com --authorized

# Save a JSON report
python3 voidsec.py web https://example.com --authorized --json report.json

# Android manifest audit
python3 voidsec.py manifest AndroidManifest.xml

# Network check
python3 voidsec.py net example.com --authorized
```

`--authorized` is required for web and network checks — it is your confirmation that you own the target or have written permission to test it.

## 🧩 Built from

voidsec unifies three earlier tools by the same author:

- [droid-manifest-auditor](https://github.com/talekarvishwa771-cpu/droid-manifest-auditor) — AndroidManifest analysis
- [netpulse-cli-tool](https://github.com/talekarvishwa771-cpu/netpulse-cli-tool) — network diagnostics
- A passive website security scanner

---

<div align="center">

**Created by void.725**

⭐ If this was useful, consider starring the repo!

</div>

#!/usr/bin/env python3
"""
voidsec - Unified Security Testing Toolkit
Combines Vishwa's tools into one:
  - Website passive security scan   (from website_bug_scanner)
  - AndroidManifest.xml audit       (from droid-manifest-auditor / droidguard)
  - Network diagnostics             (from netpulse-cli-tool)

Defensive / passive checks only. No exploitation, no brute force,
no payload injection. Only test systems you own or have written
permission to test. Web and network checks require --authorized.

Usage:
  python3 voidsec.py web https://example.com --authorized
  python3 voidsec.py web https://example.com --authorized --json report.json
  python3 voidsec.py manifest AndroidManifest.xml
  python3 voidsec.py net example.com --authorized
"""

import argparse
import json
import os
import platform
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import urlparse

# ---------- shared ----------

RED, YELLOW, GREEN, CYAN, BOLD, RESET = (
    "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[1m", "\033[0m",
)

BANNER = f"""{CYAN}{BOLD}
 __   _____  ___ ___  ___ ___ ___
 \\ \\ / / _ \\|_ _|   \\/ __| __/ __|
  \\ V / (_) || || |) \\__ \\ _| (__
   \\_/ \\___/|___|___/|___/___\\___|
   unified security testing toolkit
{RESET}"""

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3, "OK": 4}
SEVERITY_COLOR = {"HIGH": RED, "MEDIUM": YELLOW, "LOW": CYAN, "INFO": CYAN, "OK": GREEN}


class Report:
    def __init__(self, title, target):
        self.title = title
        self.target = target
        self.findings = []  # dicts: severity, check, detail, fix

    def add(self, severity, check, detail, fix=""):
        self.findings.append(
            {"severity": severity, "check": check, "detail": detail, "fix": fix}
        )

    def counts(self):
        c = {}
        for f in self.findings:
            c[f["severity"]] = c.get(f["severity"], 0) + 1
        return c

    def print(self):
        print(f"\n{BOLD}=== {self.title} ==={RESET}")
        print(f"Target: {self.target}\n")
        for f in sorted(self.findings, key=lambda x: SEVERITY_ORDER[x["severity"]]):
            color = SEVERITY_COLOR[f["severity"]]
            print(f"{color}[{f['severity']}]{RESET} {f['check']}: {f['detail']}")
            if f["fix"]:
                print(f"        Fix: {f['fix']}")
        c = self.counts()
        summary = ", ".join(
            f"{k}={c[k]}" for k in ["HIGH", "MEDIUM", "LOW", "INFO", "OK"] if k in c
        )
        print(f"\n{BOLD}Summary:{RESET} {summary}  (total checks: {len(self.findings)})")

    def save_json(self, path):
        data = {
            "tool": "voidsec",
            "title": self.title,
            "target": self.target,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": self.counts(),
            "findings": self.findings,
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        print(f"[+] JSON report saved to {path}")


def require_authorized(args):
    if not getattr(args, "authorized", False):
        print(f"{RED}[-] Refusing to run without --authorized.{RESET}")
        print("    Only test websites/systems you own or have written permission to test.")
        sys.exit(2)


# ---------- web scan (passive) ----------

SECURITY_HEADERS = {
    "Strict-Transport-Security": ("MEDIUM", "Forces HTTPS; prevents downgrade attacks."),
    "Content-Security-Policy": ("MEDIUM", "Limits XSS and data injection."),
    "X-Frame-Options": ("LOW", "Prevents clickjacking via iframes."),
    "X-Content-Type-Options": ("LOW", "Prevents MIME-type sniffing."),
    "Referrer-Policy": ("LOW", "Controls referrer information leakage."),
    "Permissions-Policy": ("LOW", "Restricts browser features like camera/mic."),
}

SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/wp-config.php", "/config.php",
    "/backup.zip", "/.DS_Store", "/phpinfo.php",
]


def http_get(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "voidsec/1.0 (authorized security check)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), url
    except Exception as e:
        return None, {}, str(e)


def check_ssl(hostname, report):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days = (expiry - datetime.now(timezone.utc)).days
            if days < 0:
                report.add("HIGH", "SSL certificate", f"EXPIRED {abs(days)} days ago",
                           "Renew the SSL certificate immediately.")
            elif days < 30:
                report.add("MEDIUM", "SSL certificate", f"Expires in {days} days ({not_after})",
                           "Renew soon; enable auto-renewal (Let's Encrypt).")
            else:
                report.add("OK", "SSL certificate", f"Valid, expires in {days} days")
        issuer = dict(x[0] for x in cert.get("issuer", []))
        if issuer.get("organizationName"):
            report.add("INFO", "SSL issuer", issuer["organizationName"])
    except ssl.SSLCertVerificationError as e:
        report.add("HIGH", "SSL certificate", f"Certificate verification failed: {e}",
                   "Install a valid, trusted SSL certificate.")
    except Exception as e:
        report.add("INFO", "SSL certificate",
                   f"Could not check TLS from this network ({e}). Verify manually in a browser.")


def web_scan(url, check_sensitive=True):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    report = Report("Website Security Scan", url)

    if parsed.scheme != "https":
        report.add("HIGH", "HTTPS", "Site URL uses plain HTTP",
                   "Install SSL and redirect all traffic to HTTPS.")
    else:
        check_ssl(parsed.hostname, report)

    status, headers, final_url = http_get(url)
    if status is None:
        report.add("HIGH", "Reachability", f"Could not fetch site: {final_url}")
        return report
    report.add("INFO", "HTTP status", f"{status} (final URL: {final_url})")
    lower = {k.lower(): v for k, v in headers.items()}

    for header, (severity, why) in SECURITY_HEADERS.items():
        if header.lower() in lower:
            report.add("OK", f"Header {header}", "Present")
        else:
            report.add(severity, f"Header {header}", f"Missing. {why}",
                       f"Add the {header} response header.")

    server = lower.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        report.add("LOW", "Server header", f"Reveals version: {server}",
                   "Hide version numbers in server configuration.")
    powered = lower.get("x-powered-by", "")
    if powered:
        sev = "MEDIUM" if any(ch.isdigit() for ch in powered) else "LOW"
        report.add(sev, "X-Powered-By", f"Reveals technology: {powered}",
                   "Remove the X-Powered-By header; keep software updated.")

    cookie = lower.get("set-cookie", "")
    if cookie:
        if "secure" not in cookie.lower():
            report.add("MEDIUM", "Cookie flags", "Secure flag missing",
                       "Set Secure on session cookies.")
        if "httponly" not in cookie.lower():
            report.add("MEDIUM", "Cookie flags", "HttpOnly flag missing",
                       "Set HttpOnly on session cookies.")
        if "samesite" not in cookie.lower():
            report.add("LOW", "Cookie flags", "SameSite flag missing",
                       "Set SameSite=Lax or Strict on session cookies.")
        if all(f in cookie.lower() for f in ("secure", "httponly", "samesite")):
            report.add("OK", "Cookie flags", "Secure, HttpOnly, SameSite all set")

    if check_sensitive:
        base = f"{parsed.scheme}://{parsed.netloc}"
        for path in SENSITIVE_PATHS:
            code, _, _ = http_get(base + path, timeout=8)
            if code == 200:
                report.add("HIGH", f"Exposed file {path}",
                           "Returns HTTP 200 — verify contents are not public",
                           f"Block access to {path} in server config; remove backups from web root.")
            elif code in (401, 403):
                report.add("OK", f"Exposed file {path}", f"Blocked ({code})")
            elif code == 404:
                report.add("OK", f"Exposed file {path}", "Not found (404)")

    return report


# ---------- Android manifest audit ----------

NS = "{http://schemas.android.com/apk/res/android}"

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "Reading SMS messages. High privacy risk.",
    "android.permission.RECEIVE_SMS": "Intercepting SMS (can bypass 2FA).",
    "android.permission.SEND_SMS": "Sending SMS (premium-number fraud risk).",
    "android.permission.READ_CONTACTS": "Reading user contacts.",
    "android.permission.ACCESS_FINE_LOCATION": "Precise GPS location.",
    "android.permission.RECORD_AUDIO": "Microphone recording (eavesdropping risk).",
    "android.permission.CAMERA": "Camera access.",
    "android.permission.READ_PHONE_STATE": "Device state, phone number, IMEI.",
    "android.permission.SYSTEM_ALERT_WINDOW": "Overlays (tapjacking/phishing risk).",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Auto-start at boot (persistence).",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Writing shared storage (deprecated).",
    "android.permission.READ_EXTERNAL_STORAGE": "Reading shared storage.",
    "android.permission.PROCESS_OUTGOING_CALLS": "Intercepting outgoing calls.",
}


def manifest_audit(path):
    report = Report("AndroidManifest Audit", path)
    if not os.path.exists(path):
        print(f"{RED}[-] File not found: {path}{RESET}", file=sys.stderr)
        sys.exit(1)
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        print(f"{RED}[-] XML parse error: {e}{RESET}", file=sys.stderr)
        sys.exit(1)

    report.add("INFO", "Package", root.attrib.get("package", "Unknown"))

    perms = [
        el.attrib.get(f"{NS}name", "")
        for el in root.findall("uses-permission")
    ]
    dangerous = [p for p in perms if p in DANGEROUS_PERMISSIONS]
    for p in dangerous:
        report.add("MEDIUM", "Dangerous permission", f"{p} — {DANGEROUS_PERMISSIONS[p]}",
                   "Remove if not essential; justify in Play Store declaration.")
    report.add("INFO", "Permissions", f"{len(perms)} total, {len(dangerous)} dangerous")

    app = root.find("application")
    if app is not None:
        def attr(name):
            return app.attrib.get(f"{NS}{name}")

        if attr("debuggable") == "true":
            report.add("HIGH", "android:debuggable", "true — app can be debugged in production",
                       "Set debuggable=false for release builds.")
        else:
            report.add("OK", "android:debuggable", "Not enabled")

        if attr("allowBackup") == "true":
            report.add("MEDIUM", "android:allowBackup", "true — data extractable via adb backup",
                       "Set allowBackup=false or use backup rules.")
        if attr("usesCleartextTraffic") == "true":
            report.add("HIGH", "Cleartext traffic", "HTTP allowed — data can be intercepted",
                       "Set usesCleartextTraffic=false; use HTTPS everywhere.")
        if attr("networkSecurityConfig") is None:
            report.add("LOW", "Network security config", "Not defined",
                       "Add a networkSecurityConfig to enforce TLS and pinning.")

    exported = 0
    for tag in ("activity", "service", "receiver", "provider"):
        for el in root.iter(tag):
            if el.attrib.get(f"{NS}exported") == "true" and el.find("intent-filter") is None:
                exported += 1
                name = el.attrib.get(f"{NS}name", "?")
                report.add("MEDIUM", f"Exported {tag}", f"{name} exported without intent-filter",
                           "Set exported=false unless other apps must access it.")
    if exported == 0:
        report.add("OK", "Exported components", "No risky exported components found")

    return report


# ---------- network diagnostics ----------

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 8080, 8443]
RISKY_PORTS = {21: "FTP (cleartext)", 23: "Telnet (cleartext)", 3306: "MySQL exposed",
               3389: "RDP exposed", 5432: "PostgreSQL exposed"}


def net_check(host):
    report = Report("Network Check", host)
    try:
        ip = socket.gethostbyname(host)
        report.add("INFO", "DNS", f"{host} resolves to {ip}")
    except socket.gaierror:
        report.add("HIGH", "DNS", f"Could not resolve {host}")
        return report

    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        out = subprocess.check_output(
            ["ping", param, "4", host], stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=15,
        )
        last = [ln for ln in out.splitlines() if "avg" in ln or "Average" in ln]
        report.add("OK", "Ping", last[0].strip() if last else "Host responded")
    except Exception:
        report.add("INFO", "Ping", "No ping response (may be firewalled — not a flaw)")

    start = time.time()
    status, _, _ = http_get(f"https://{host}", timeout=8)
    if status:
        ms = (time.time() - start) * 1000
        report.add("OK", "HTTPS", f"Status {status}, {ms:.0f} ms")
    else:
        report.add("MEDIUM", "HTTPS", "No HTTPS response",
                   "Ensure the site serves HTTPS with a valid certificate.")

    open_ports = []
    for port in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.2)
        if s.connect_ex((ip, port)) == 0:
            open_ports.append(port)
            if port in RISKY_PORTS:
                report.add("HIGH", f"Port {port}", f"OPEN — {RISKY_PORTS[port]}",
                           "Close or firewall this port; restrict to trusted IPs.")
            else:
                report.add("INFO", f"Port {port}", "OPEN")
        s.close()
    report.add("INFO", "Open ports", ", ".join(map(str, open_ports)) or "none of the common ports")
    return report


# ---------- main ----------

def main():
    parser = argparse.ArgumentParser(
        description="voidsec — unified defensive security testing toolkit"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_web = sub.add_parser("web", help="Passive website security scan")
    p_web.add_argument("url")
    p_web.add_argument("--authorized", action="store_true",
                       help="Confirm you own the site or have written permission")
    p_web.add_argument("--no-sensitive", action="store_true",
                       help="Skip exposed-file checks")
    p_web.add_argument("--json", metavar="FILE", help="Save JSON report")

    p_man = sub.add_parser("manifest", help="Audit an AndroidManifest.xml")
    p_man.add_argument("file")
    p_man.add_argument("--json", metavar="FILE", help="Save JSON report")

    p_net = sub.add_parser("net", help="Network diagnostics (ping, HTTPS, common ports)")
    p_net.add_argument("host")
    p_net.add_argument("--authorized", action="store_true",
                       help="Confirm you own the host or have written permission")
    p_net.add_argument("--json", metavar="FILE", help="Save JSON report")

    args = parser.parse_args()
    print(BANNER)

    if args.command == "web":
        require_authorized(args)
        report = web_scan(args.url, check_sensitive=not args.no_sensitive)
    elif args.command == "manifest":
        report = manifest_audit(args.file)
    else:
        require_authorized(args)
        report = net_check(args.host)

    report.print()
    if getattr(args, "json", None):
        report.save_json(args.json)


if __name__ == "__main__":
    main()

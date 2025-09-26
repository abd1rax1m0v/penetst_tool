#!/usr/bin/env python3
# advanced_site_audit_verbose.py
"""
AdvancedSiteAudit (verbose Uzbek report)

Features:
- CLI or interactive targets (single or comma-separated)
- Passive checks: security headers, robots.txt, sitemap.xml
- TLS cert details and days until expiry
- Common admin/login path checks (HEAD then GET)
- Directory listing detection
- WordPress passive hinting
- Optional deep mode: reflected-param check and light TCP port scan
- JSON report (--out)
- Human-readable Uzbek report (--report) as TXT or HTML
- Optional PDF generation if wkhtmltopdf + pdfkit are available

IMPORTANT:
- Use only on targets you OWN or have explicit written permission to test.
- This tool does NOT perform exploits or brute-force.
"""

import argparse
import datetime
import json
import socket
import ssl
import sys
import re
from html import escape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlencode

import requests

# Optional PDF support
try:
    import pdfkit
    PDFKIT_AVAILABLE = True
except Exception:
    PDFKIT_AVAILABLE = False

# ---------- Config ----------
TIMEOUT = 10
USER_AGENT = "AdvancedSiteAudit/1.2 (+https://yourdomain.example)"
COMMON_PATHS = [
    "/admin/", "/administrator/", "/wp-admin/", "/wp-login.php", "/login/",
    "/cms/", "/user/login", "/manager/html", "/phpmyadmin/", "/.git/", "/.env",
    "/backup/", "/backups/", "/server-status", "/wp-json/", "/xmlrpc.php"
]
PORTS_TO_CHECK = [21, 22, 80, 443, 8080, 8443]
REFLECT_TEST_PARAM = "__audit_token"
# ---------------------------


class MetaParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta = {}
        self.title = None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "meta":
            d = {k.lower(): v for k, v in attrs}
            if "name" in d and "content" in d:
                self.meta[d["name"].lower()] = d["content"]
            if "property" in d and "content" in d:
                self.meta[d["property"].lower()] = d["content"]
        if tag.lower() == "title":
            self._in_title = True

    def handle_data(self, data):
        if self._in_title:
            self.title = (self.title or "") + data

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self._in_title = False


def fetch(session, url, method="GET", allow_redirects=True, stream=False):
    try:
        if method == "GET":
            return session.get(url, timeout=TIMEOUT, allow_redirects=allow_redirects, stream=stream)
        elif method == "HEAD":
            return session.head(url, timeout=TIMEOUT, allow_redirects=allow_redirects)
    except Exception:
        return None


def tls_info(hostname, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                notAfter = cert.get("notAfter")
                notBefore = cert.get("notBefore")
                san = cert.get("subjectAltName")
                issuer = cert.get("issuer")
                days_left = None
                try:
                    exp = datetime.datetime.strptime(notAfter, "%b %d %H:%M:%S %Y %Z")
                    days_left = (exp - datetime.datetime.utcnow()).days
                except Exception:
                    pass
                return {
                    "notBefore": notBefore,
                    "notAfter": notAfter,
                    "days_until_expiry": days_left,
                    "subject": cert.get("subject"),
                    "issuer": issuer,
                    "san": san
                }
    except Exception as e:
        return {"error": str(e)}


def check_security_headers(headers):
    h = {k.lower(): v for k, v in headers.items()}
    result = {
        "strict_transport_security": h.get("strict-transport-security"),
        "content_security_policy": h.get("content-security-policy"),
        "x_frame_options": h.get("x-frame-options"),
        "x_xss_protection": h.get("x-xss-protection"),
        "x_content_type_options": h.get("x-content-type-options"),
        "referrer_policy": h.get("referrer-policy"),
        "permissions_policy": h.get("permissions-policy") or h.get("feature-policy"),
        "server": h.get("server"),
        "set_cookie": h.get("set-cookie")
    }
    return result


def detect_directory_listing(text):
    if not text:
        return False
    t = text.lower()
    markers = ["index of /", "<title>index of", "directory listing for", "parent directory"]
    return any(m in t for m in markers)


def simple_fingerprint(resp_text, headers):
    p = {}
    srv = headers.get("server")
    if srv:
        p["server_header"] = srv
    mp = MetaParser()
    if resp_text:
        mp.feed(resp_text[:200000])
        if "generator" in mp.meta:
            p["generator"] = mp.meta["generator"]
        if mp.title:
            p["title"] = mp.title.strip()
    return p


def check_common_paths(session, base_url):
    results = []
    for p in COMMON_PATHS:
        url = urljoin(base_url, p)
        try:
            r = fetch(session, url, method="HEAD")
            if r is None or (r.status_code >= 400):
                r = fetch(session, url, method="GET")
            entry = {
                "path": p,
                "url": url,
                "status": r.status_code if r else None,
                "final_url": r.url if r else None,
                "directory_listing": detect_directory_listing(r.text) if r and r.text else False
            }
        except Exception as e:
            entry = {"path": p, "url": url, "error": str(e)}
        results.append(entry)
    return results


def reflected_param_check(session, base_url):
    token = "AUDIT" + datetime.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    params = {REFLECT_TEST_PARAM: token}
    test_url = base_url + ("&" if "?" in base_url else "?") + urlencode(params)
    try:
        r = fetch(session, test_url, method="GET")
        if r and token in (r.text or ""):
            return {"reflected": True, "test_url": test_url}
    except Exception:
        pass
    return {"reflected": False}


def port_scan(hostname, ports, timeout=1):
    open_ports = []
    for port in ports:
        try:
            with socket.create_connection((hostname, port), timeout=timeout) as s:
                open_ports.append(port)
        except Exception:
            pass
    return open_ports


def wp_version_hint(session, base):
    hint = {"is_wp": False, "version": None, "wp_admin": False, "wp_json": False}
    try:
        r_login = fetch(session, urljoin(base, "/wp-login.php"), method="GET")
        if r_login and r_login.status_code < 400:
            hint["wp_admin"] = True
        r_json = fetch(session, urljoin(base, "/wp-json/"), method="GET")
        if r_json and r_json.status_code < 400:
            hint["wp_json"] = True
            try:
                j = r_json.json()
                if isinstance(j, dict):
                    hint["wp_json_info"] = list(j.keys())[:5]
            except Exception:
                pass
        r_home = fetch(session, base, method="GET")
        if r_home and r_home.status_code < 400:
            mp = MetaParser()
            mp.feed(r_home.text[:200000])
            g = mp.meta.get("generator")
            if g and "wordpress" in g.lower():
                hint["is_wp"] = True
                hint["version"] = g
    except Exception:
        pass
    return hint


def remediation_suggestions(findings):
    suggestions = []
    for f in findings:
        text = f
        priority = "O'rta"
        advice = ""
        if "Missing Strict-Transport-Security" in f or "HSTS" in f:
            priority = "O'rta"
            advice = "Strict-Transport-Security (HSTS) header qoʻshing: max-age va kerak boʻlsa includeSubDomains; preload bilan ehtiyotkorlik bilan ishlang."
        elif "No Content-Security-Policy" in f:
            priority = "Oliy"
            advice = "Content-Security-Policy (CSP) joriy qiling. Avval report-only rejimida ishga tushiring va kerakli resurslarni ruxsat bering."
        elif "X-Frame-Options" in f or "clickjacking" in f:
            priority = "Past"
            advice = "X-Frame-Options yoki CSP frame-ancestors yordamida clickjacking'dan himoyalang."
        elif "Missing X-Content-Type-Options" in f:
            priority = "Past"
            advice = "X-Content-Type-Options: nosniff qoʻshing, MIME-sniffingdan himoya uchun."
        elif "No Referrer-Policy" in f:
            priority = "Past"
            advice = "Referrer-Policy header qoʻshing (masalan: strict-origin-when-cross-origin)."
        elif "TLS" in f and "expires" in f:
            priority = "Oliy"
            advice = "TLS sertifikatini yangilang va avtomatlashtirilgan yangilash (Let's Encrypt/ACME) qoʻshing."
        elif "Server header present" in f:
            priority = "Past"
            advice = "Server header'dagi keraksiz versiya/discloserlarni kamaytirish va serverni yangilab boring."
        elif "directory listings" in f:
            priority = "O'rta"
            advice = "Web-serverda directory listingni oʻchirib qoʻying va webrootdan maxfiy fayllarni olib tashlang."
        elif "Reflected parameter detected" in f:
            priority = "Oliy"
            advice = "Kiritilayotgan parametrlarni sanitizatsiya qiling va kerakli encode/escape qoʻllang; manual tekshiruv o'tkazing."
        elif "Open ports detected" in f:
            priority = "O'rta"
            advice = "Keraksiz portlarni yoping, firewall qoidalarini sozlang va xizmatlarga faqat kerakli IP'larni ruxsat bering."
        else:
            priority = "Past"
            advice = "Qoʻshimcha tekshiruv va manual audit tavsiya etiladi."
        suggestions.append({"finding": text, "priority": priority, "advice": advice})
    return suggestions


def run_audit(target, deep=False):
    out = {
        "target": target,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "reachable": False,
        "http_status": None,
        "final_url": None,
        "security_headers": {},
        "tls": {},
        "robots": {},
        "sitemap": {},
        "common_paths": [],
        "directory_listings": [],
        "fingerprint": {},
        "wp_hint": {},
        "reflected_param": {},
        "open_ports": [],
        "findings": [],
        "remediations": []
    }

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        target = "https://" + target
        parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"

    resp = fetch(session, target)
    if not resp:
        out["findings"].append("Target bilan bog‘lanuvchi muammo yoki so‘rov muvaffaqiyatsiz.")
        return out
    out["reachable"] = True
    out["http_status"] = resp.status_code
    out["final_url"] = resp.url

    out["security_headers"] = check_security_headers(resp.headers)

    if parsed.scheme == "https":
        out["tls"] = tls_info(parsed.hostname, 443)

    rrobots = fetch(session, urljoin(base, "/robots.txt"))
    if rrobots and rrobots.status_code == 200:
        out["robots"] = {"exists": True, "content_snippet": rrobots.text[:5000]}
    else:
        out["robots"] = {"exists": False}

    rsitemap = fetch(session, urljoin(base, "/sitemap.xml"))
    if rsitemap and rsitemap.status_code == 200:
        out["sitemap"] = {"exists": True, "content_snippet": rsitemap.text[:5000]}
    else:
        out["sitemap"] = {"exists": False}

    out["common_paths"] = check_common_paths(session, base)

    for check in ["", "/uploads/", "/files/", "/static/", "/wp-content/uploads/"]:
        try:
            r = fetch(session, urljoin(base, check))
            if r and detect_directory_listing(r.text):
                out["directory_listings"].append(r.url)
        except Exception:
            pass

    out["fingerprint"] = simple_fingerprint(resp.text if resp else "", resp.headers)
    out["wp_hint"] = wp_version_hint(session, base)

    if deep:
        out["reflected_param"] = reflected_param_check(session, resp.url)
        try:
            out["open_ports"] = port_scan(parsed.hostname, PORTS_TO_CHECK)
        except Exception as e:
            out["open_ports_error"] = str(e)

    # Findings
    fh = out["security_headers"]
    if not fh.get("strict_transport_security"):
        out["findings"].append("Missing Strict-Transport-Security header (HSTS).")
    if not fh.get("content_security_policy"):
        out["findings"].append("No Content-Security-Policy header detected.")
    if not fh.get("x_frame_options"):
        out["findings"].append("No X-Frame-Options header — potential clickjacking risk.")
    if not fh.get("x_content_type_options"):
        out["findings"].append("Missing X-Content-Type-Options header.")
    if not fh.get("referrer_policy"):
        out["findings"].append("No Referrer-Policy header.")
    if out.get("tls", {}).get("error"):
        out["findings"].append("TLS tekshiruvida xato: " + out["tls"].get("error"))
    else:
        days = out.get("tls", {}).get("days_until_expiry")
        if isinstance(days, int) and days < 30:
            out["findings"].append("TLS certificate expires within 30 days.")
    if out["fingerprint"].get("server_header"):
        out["findings"].append("Server header present: " + str(out["fingerprint"]["server_header"]))
    if out["directory_listings"]:
        out["findings"].append("Detected possible directory listings on: " + ", ".join(out["directory_listings"]))
    if deep and out.get("reflected_param", {}).get("reflected"):
        out["findings"].append("Reflected parameter detected (possible reflection/XSS vector) — requires manual validation.")
    if deep and out.get("open_ports"):
        out["findings"].append("Open ports detected (non-exhaustive): " + ", ".join(str(p) for p in out["open_ports"]))

    out["remediations"] = remediation_suggestions(out["findings"])
    return out


def pretty_print(out):
    print("=" * 70)
    print(f"Target: {out.get('target')}")
    print(f"Checked at: {out.get('timestamp')}")
    print(f"Reachable: {out.get('reachable')}  HTTP: {out.get('http_status')}")
    print("-" * 70)
    print("Security headers summary:")
    for k, v in out.get("security_headers", {}).items():
        print(f"  {k}: {v}")
    print("-" * 70)
    print("TLS info:")
    if out.get("tls"):
        if out["tls"].get("error"):
            print("  TLS error:", out["tls"]["error"])
        else:
            print("  notAfter:", out["tls"].get("notAfter"))
            print("  days_until_expiry:", out["tls"].get("days_until_expiry"))
            if out["tls"].get("san"):
                print("  SAN:", out["tls"].get("san"))
    print("-" * 70)
    print("Robots.txt:", "found" if out.get("robots",{}).get("exists") else "not found")
    print("Sitemap.xml:", "found" if out.get("sitemap",{}).get("exists") else "not found")
    print("-" * 70)
    print("Common paths (sample):")
    for p in out.get("common_paths", [])[:20]:
        status = p.get("status")
        dl = p.get("directory_listing")
        print(f"  {p.get('url')} -> {status} dl={dl}")
    if out.get("directory_listings"):
        print("-" * 70)
        print("Potential directory listings detected:")
        for d in out.get("directory_listings"):
            print("  ", d)
    if out.get("reflected_param"):
        print("-" * 70)
        print("Reflected param check:", out["reflected_param"])
    if out.get("open_ports"):
        print("-" * 70)
        print("Open ports (sample):", out["open_ports"])
    print("-" * 70)
    print("Fingerprint:")
    for k, v in out.get("fingerprint", {}).items():
        print(f"  {k}: {v}")
    if out.get("wp_hint"):
        print("-" * 70)
        print("WordPress hint:")
        for k, v in out.get("wp_hint", {}).items():
            print(f"  {k}: {v}")
    print("-" * 70)
    print("Findings summary:")
    for f in out.get("findings", []):
        print("  -", f)
    print("-" * 70)
    print("Remediation suggestions (sample):")
    for r in out.get("remediations", [])[:6]:
        print(f"  [{r['priority']}] {r['finding']}")
        if r['advice']:
            print(f"     -> {r['advice']}")
    print("=" * 70)


# ---------- Verbose, concrete sentence formatter & report generator ----------
def parsed_hostname(url):
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def format_findings_verbose(out):
    """
    Return list of Uzbek-language sentences that pinpoint each finding.
    """
    target = out.get("target")
    sentences = []

    # Header-related findings
    sh = out.get("security_headers", {})
    if not sh.get("strict_transport_security"):
        sentences.append(f"{target} — HTTPS ishlasa ham Strict-Transport-Security (HSTS) yo‘q; brauzerlar uchun HSTS qo‘shing (max-age, includeSubDomains).")
    if not sh.get("content_security_policy"):
        sentences.append(f"{target} — Content-Security-Policy (CSP) header aniqlanmadi; bosh sahifa va JS yuklanadigan sahifalarda XSS himoyasi uchun CSP qo‘shishni tavsiya qilaman.")
    if not sh.get("x_frame_options"):
        sentences.append(f"{target} — X-Frame-Options yoki CSP frame-ancestors yo‘q; shu sababli clickjacking xavfi bor. Muhim sahifalar (login, settings) uchun frame bloklashni belgilang.")
    if not sh.get("x_content_type_options"):
        sentences.append(f"{target} — X-Content-Type-Options: nosniff yo‘q; brauzerlar MIME-sniffing qilmaslik uchun bu headerni qo‘shing.")
    if not sh.get("referrer_policy"):
        sentences.append(f"{target} — Referrer-Policy yo‘q; tashqi so‘rovlar orqali ortiqcha maʼlumot ketmasligi uchun 'strict-origin-when-cross-origin' tavsiya qilinadi.")

    # Cookie domain oddity
    set_cookie = sh.get("set_cookie")
    if set_cookie and "Domain=" in set_cookie:
        m = re.search(r"Domain=([^;,\s]+)", set_cookie)
        if m:
            dom = m.group(1)
            host = parsed_hostname(target)
            if dom and host and not dom.endswith(host):
                sentences.append(f"{target} — server tomonidan berilayotgan cookie domeni `{dom}` ko‘rinadi; bu development yoki noto‘g‘ri domen bo‘lishi mumkin. Cookie domainni `.{host}` ga moslang.")

    # TLS expiry
    tls = out.get("tls", {})
    if tls:
        if tls.get("error"):
            sentences.append(f"{target} — TLS tekshiruvida xato: {tls.get('error')}.")
        else:
            days = tls.get("days_until_expiry")
            if isinstance(days, int) and days < 30:
                sentences.append(f"{target} — TLS sertifikat muddati yaqinda tugaydi (taxminan {days} kun qoldi) — darhol yangilashni avtomatlashtiring.")

    # Common paths: mention accessible ones
    for p in out.get("common_paths", []):
        status = p.get("status")
        url = p.get("url")
        if status and status < 400:
            path = p.get("path")
            if "wp-login" in path or "wp-admin" in path:
                sentences.append(f"{target} — WordPress admin/login sahifasi topildi: {url} (status {status}). Agar WordPress ishlatilmasa, bu endpointni bloklang yoki ruxsatni cheklang.")
            elif ".git" in path or ".env" in path:
                sentences.append(f"{target} — Potensial maxfiy fayl yo‘li mavjud: {url} (status {status}). Agar haqiqatda mavjud bo‘lsa, darhol ushbu fayllarni webrootdan olib tashlang.")
            else:
                sentences.append(f"{target} — mavjud path topildi: {url} (status {status}). Bu joyni tekshirib, keraksiz panel yoki admin endpointlar mavjud emasligini aniqlang.")

    # Directory listings
    for d in out.get("directory_listings", []):
        sentences.append(f"{target} — Directory listing aniqlangan: {d}. Bu kataloglarda maxfiy fayllar bo‘lishi mumkin; Directory listingni o‘chiring.")

    # Reflected param (deep)
    reflected = out.get("reflected_param", {})
    if reflected.get("reflected"):
        test_url = reflected.get("test_url", "")
        sentences.append(f"{target} — Reflected parameter aniqlangan: token {REFLECT_TEST_PARAM} test URL: {test_url}. Bu XSS ehtimoli uchun manual tekshiruv talab qiladi.")

    # Open ports (deep)
    if out.get("open_ports"):
        ports = out.get("open_ports")
        sentences.append(f"{target} — Tashqi tomondan sezilgan ochiq portlar: {', '.join(str(p) for p in ports)}. Keraksiz portlarni yoping yoki firewall bilan cheklang.")

    # Server header
    srv = out.get("fingerprint", {}).get("server_header")
    if srv:
        sentences.append(f"{target} — Server header taqdim etilgan: {srv}. Agar kamroq ma'lumot oshkor qilmoqchi bo‘lsangiz, headerni minimal qilib qo‘ying yoki Cloudflare sozlamalarini tekshiring.")

    if not sentences:
        sentences.append(f"{target} — Jiddiy avtomatik aniqlangan muammolar topilmadi. Qo‘shimcha manual audit (auth logic, business logic) tavsiya qilinadi.")

    return sentences


def generate_human_report_verbose(out, path, as_html=False):
    sentences = format_findings_verbose(out)
    ts = out.get("timestamp")
    target = out.get("target")
    header = f"Sayt auditi: {target}\nVaqt: {ts}\n\n"
    body = "\n".join(f"- {s}" for s in sentences)
    footer = ("\n\nQo'shimcha: agar kerak bo'lsa, men har bir topilma uchun "
              "anıq konfiguratsion snippet (nginx/apache/cloudflare) va prioritetlangan tuzatish rejasini tayyorlab beraman.\n")

    if not as_html:
        with open(path, "w", encoding="utf-8") as f:
            f.write(header)
            f.write(body)
            f.write(footer)
        print(f"[+] Batafsil human report saqlandi: {path}")
    else:
        html = "<!doctype html><html><head><meta charset='utf-8'><title>Audit hisobot</title></head><body>"
        html += f"<h1>Sayt auditi: {escape(target)}</h1><p>Vaqt: {escape(ts)}</p><ul>"
        for s in sentences:
            html += f"<li>{escape(s)}</li>"
        html += "</ul>"
        html += ("<p>"
                 "Qo'shimcha: agar kerak bo'lsa, konfiguratsion snippet va prioritet reja tayyorlab beraman."
                 "</p>")
        html += "</body></html>"
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[+] Batafsil human HTML report saqlandi: {path}")


# ---------- Main CLI ----------
def main():
    parser = argparse.ArgumentParser(description="AdvancedSiteAudit (verbose Uzbek report)")
    parser.add_argument("--target", "-t", help="Target URL (include scheme). Single or comma-separated.")
    parser.add_argument("--out", "-o", help="Save JSON report to file (e.g. report.json)")
    parser.add_argument("--report", "-r", help="Save human-readable report (report.txt or report.html). If HTML, PDF auto-creation attempted if possible.")
    parser.add_argument("--deep", action="store_true", help="Enable deeper checks (reflected param + light port scan)")
    args = parser.parse_args()

    if not args.target:
        print("No --target provided. Enter single URL or comma-separated list:")
        raw = input("Enter target(s): ").strip()
        if not raw:
            print("No target entered. Exiting.")
            sys.exit(1)
        targets = [t.strip() for t in raw.split(",") if t.strip()]
    else:
        targets = [t.strip() for t in args.target.split(",") if t.strip()]

    print("\nIMPORTANT: faqat o'zingizning yoki yozma ruxsat olgan saytlaringizni tekshiring.")
    conf = input("Ruxsat borligini tasdiqlaysizmi? (yes/no): ").strip().lower()
    if conf not in ("yes", "y"):
        print("Aborted.")
        sys.exit(1)

    multiple = len(targets) > 1
    for idx, tgt in enumerate(targets, start=1):
        print(f"\n=== Auditing {idx}/{len(targets)}: {tgt} ===")
        out = run_audit(tgt, deep=args.deep)
        pretty_print(out)

        # Save JSON
        if args.out:
            if multiple:
                base = args.out
                if base.lower().endswith(".json"):
                    name = base[:-5] + f"_{idx}.json"
                else:
                    name = base + f"_{idx}.json"
            else:
                name = args.out
            with open(name, "w", encoding="utf-8") as f:
                json.dump(out, f, ensure_ascii=False, indent=2)
            print(f"[+] JSON saqlandi: {name}")

        # Save human report
        if args.report:
            if multiple:
                base = args.report
                if base.lower().endswith(".html"):
                    name = base[:-5] + f"_{idx}.html"
                    generate_human_report_verbose(out, name, as_html=True)
                    # try pdf
                    if PDFKIT_AVAILABLE:
                        try:
                            pdf_path = name.rsplit(".", 1)[0] + ".pdf"
                            pdfkit.from_file(name, pdf_path)
                            print(f"[+] PDF yaratildi: {pdf_path}")
                        except Exception as e:
                            print(f"[!] PDF yaratishda xato: {e}")
                elif base.lower().endswith(".txt"):
                    name = base[:-4] + f"_{idx}.txt"
                    generate_human_report_verbose(out, name, as_html=False)
                else:
                    name = base + f"_{idx}.txt"
                    generate_human_report_verbose(out, name, as_html=False)
            else:
                name = args.report
                if name.lower().endswith(".html"):
                    generate_human_report_verbose(out, name, as_html=True)
                    if PDFKIT_AVAILABLE:
                        try:
                            pdf_path = name.rsplit(".", 1)[0] + ".pdf"
                            pdfkit.from_file(name, pdf_path)
                            print(f"[+] PDF yaratildi: {pdf_path}")
                        except Exception as e:
                            print(f"[!] PDF yaratishda xato: {e}")
                elif name.lower().endswith(".txt"):
                    generate_human_report_verbose(out, name, as_html=False)
                else:
                    generate_human_report_verbose(out, name, as_html=False)


if __name__ == "__main__":
    main()

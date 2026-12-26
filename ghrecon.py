#!/usr/bin/env python3
"""
GH-Recon v8 — GitHub Recon + Powerful Self Web Audit (http/https)
Authorized use only: localhost / private IP / domain milik sendiri.
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

try:
    from db import LootDB
except ImportError:
    LootDB = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()
API = "https://api.github.com"
WEB_UA = "GHRecon-SelfAudit/1.0"

# ===================== SECRET PATTERNS =====================
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    "Google API": r"AIza[0-9A-Za-z\-_]{35}",
    "Private Key": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
}


def expand_short_url(url):
    try:
        return requests.head(url, allow_redirects=True, timeout=10).url
    except Exception:
        return url


def parse_target(value):
    value = value.strip()
    if value.startswith(("https://git.io/", "http://git.io/")):
        value = expand_short_url(value)
    value = value.rstrip("/")
    m = re.match(r"(?:https?://)?([^.]+)\.github\.io(?:/|$)", value)
    if m:
        return m.group(1), None
    m = re.match(r"git@github\.com:([^/]+)/(.+?)(?:\.git)?$", value)
    if m:
        return m.group(1), m.group(2).removesuffix(".git")
    value = re.sub(r"^https?://", "", value)
    value = re.sub(r"^www\.", "", value)
    value = re.sub(r"^github\.com/", "", value)
    parts = [p for p in value.split("/") if p]
    if not parts:
        return value, None
    if len(parts) >= 2 and parts[0] in ("orgs", "users"):
        return parts[1], None
    owner = parts[0]
    repo = parts[1].removesuffix(".git") if len(parts) >= 2 else None
    return owner, repo


def headers(token=None):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def fetch(url, token=None):
    try:
        r = requests.get(url, headers=headers(token), timeout=20)
        if r.status_code in (403, 404):
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException:
        return None


def get_user_repos(user, token, limit=100):
    repos, page = [], 1
    while len(repos) < limit:
        batch = fetch(f"{API}/users/{user}/repos?per_page=100&page={page}", token)
        if not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return repos[:limit]


def init_db(args):
    return LootDB(getattr(args, "db", None)) if LootDB else None


# ===================== WEB GUARD =====================
def is_private_or_local(host):
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def web_guard(url, allow_remote=False):
    host = urlparse(url).hostname or ""
    if is_private_or_local(host):
        return
    if not allow_remote:
        console.print(
            "[red]Target publik. Jalankan dengan --i-own-this hanya jika "
            "website/domain ini milikmu sendiri.[/red]"
        )
        sys.exit(1)
    console.print(f"[yellow]Remote target: {host} (konfirmasi pemilik)[/yellow]")


def web_req(url, method="GET", **kw):
    kw.setdefault("timeout", 12)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": WEB_UA})
    return requests.request(method, url, **kw)


# ===================== ATTACK ENGINE =====================
def check_headers(base):
    out = []
    try:
        r = web_req(base)
    except Exception as e:
        return [{"category": "connect", "severity": "high",
                 "title": "Connection failed", "detail": str(e), "evidence": ""}]
    h = {k.lower(): v for k, v in r.headers.items()}
    expected = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }
    for k, label in expected.items():
        if k not in h:
            out.append({
                "category": "headers", "severity": "medium",
                "title": f"Missing {label}",
                "detail": f"Header {k} tidak ada",
                "evidence": "",
            })
    if "server" in h:
        out.append({
            "category": "headers", "severity": "low",
            "title": "Server header exposed",
            "detail": f"Server: {h['server']}", "evidence": h["server"],
        })
    if "x-powered-by" in h:
        out.append({
            "category": "headers", "severity": "low",
            "title": "X-Powered-By exposed",
            "detail": h["x-powered-by"], "evidence": h["x-powered-by"],
        })
    return out


def check_tls(base):
    out = []
    u = urlparse(base)
    if u.scheme != "https":
        out.append({
            "category": "tls", "severity": "medium",
            "title": "HTTP tanpa HTTPS",
            "detail": "Target tidak menggunakan HTTPS",
            "evidence": base,
        })
        return out
    host, port = u.hostname, u.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                ver = ss.version()
                if ver in ("TLSv1", "TLSv1.1"):
                    out.append({
                        "category": "tls", "severity": "high",
                        "title": f"Old TLS version {ver}",
                        "detail": "Gunakan TLS 1.2+", "evidence": ver,
                    })
    except Exception as e:
        out.append({
            "category": "tls", "severity": "medium",
            "title": "TLS check error", "detail": str(e), "evidence": "",
        })
    return out


def check_exposed(base):
    out = []
    paths = [
        "/.git/HEAD", "/.git/config", "/.env", "/.env.local",
        "/config.php", "/wp-config.php", "/backup.zip", "/db.sql",
        "/phpinfo.php", "/.htaccess", "/server-status", "/robots.txt",
        "/sitemap.xml",
    ]
    t = Table(title="Exposed Files", box=box.ROUNDED)
    t.add_column("Path", style="cyan")
    t.add_column("Status")
    t.add_column("Size", style="dim")

    def probe(p):
        try:
            r = web_req(urljoin(base, p))
            return p, r.status_code, len(r.content), r.text[:200]
        except Exception as e:
            return p, -1, 0, str(e)

    with ThreadPoolExecutor(max_workers=8) as ex:
        for p, code, size, _ in ex.map(probe, paths):
            if code == 200:
                sev = "high" if p in ("/.env", "/.git/HEAD", "/.git/config",
                                      "/wp-config.php", "/db.sql") else "medium"
                out.append({
                    "category": "exposed", "severity": sev,
                    "title": f"Exposed {p}",
                    "detail": f"HTTP 200, size={size}",
                    "evidence": urljoin(base, p),
                })
                t.add_row(p, "[red]200 OPEN[/red]", str(size))
            else:
                t.add_row(p, str(code) if code != -1 else "ERR", "-")
    console.print(t)
    return out


def check_methods(base):
    out = []
    try:
        r = requests.options(base, timeout=10, verify=False,
                             headers={"User-Agent": WEB_UA})
        allow = r.headers.get("Allow", r.headers.get("allow", ""))
        if "TRACE" in allow.upper():
            out.append({
                "category": "methods", "severity": "medium",
                "title": "TRACE method enabled",
                "detail": f"Allow: {allow}", "evidence": allow,
            })
        if "PUT" in allow.upper() or "DELETE" in allow.upper():
            out.append({
                "category": "methods", "severity": "low",
                "title": "Dangerous HTTP methods allowed",
                "detail": f"Allow: {allow}", "evidence": allow,
            })
    except Exception:
        pass
    return out


def check_cors(base):
    out = []
    try:
        r = requests.get(base, timeout=10, verify=False,
                         headers={"User-Agent": WEB_UA,
                                  "Origin": "https://evil.example"})
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == "*" and acac.lower() == "true":
            out.append({
                "category": "cors", "severity": "high",
                "title": "CORS wildcard + credentials",
                "detail": f"ACAO={acao}, ACAC={acac}",
                "evidence": f"ACAO={acao}",
            })
        elif acao == "*":
            out.append({
                "category": "cors", "severity": "low",
                "title": "CORS wildcard",
                "detail": f"ACAO={acao}", "evidence": acao,
            })
    except Exception:
        pass
    return out


def check_cookies(base):
    out = []
    try:
        r = web_req(base)
        sc = r.headers.get("Set-Cookie", "")
        for cookie in re.split(r",(?=\s*\w+=)", sc):
            if "HttpOnly" not in cookie:
                out.append({
                    "category": "cookie", "severity": "medium",
                    "title": "Cookie tanpa HttpOnly",
                    "detail": cookie[:120], "evidence": cookie[:120],
                })
            if "Secure" not in cookie and urlparse(base).scheme == "https":
                out.append({
                    "category": "cookie", "severity": "medium",
                    "title": "Cookie tanpa Secure (HTTPS)",
                    "detail": cookie[:120], "evidence": cookie[:120],
                })
            if "SameSite" not in cookie:
                out.append({
                    "category": "cookie", "severity": "low",
                    "title": "Cookie tanpa SameSite",
                    "detail": cookie[:120], "evidence": cookie[:120],
                })
    except Exception:
        pass
    return out


def check_forms(base):
    out = []
    forms_count = inputs_count = 0
    try:
        r = web_req(base)
        html = r.text
        forms_count = len(re.findall(r"<form[^>]*>", html, re.I))
        inputs_count = len(re.findall(r"<input[^>]*>", html, re.I))
        if forms_count > 0 and not any(
            x in html.lower() for x in ("csrf", "_token", "authenticity_token")
        ):
            out.append({
                "category": "form", "severity": "medium",
                "title": "Form tanpa indikasi CSRF token",
                "detail": f"{forms_count} form, {inputs_count} input",
                "evidence": "",
            })
        js = re.findall(r"src=[\"']([^\"']+\.js[^\"']*)[\"']", html, re.I)
        if js:
            out.append({
                "category": "js", "severity": "info",
                "title": f"{len(js)} JS files",
                "detail": ", ".join(js[:5]), "evidence": "",
            })
    except Exception:
        pass
    return out, forms_count, inputs_count


def check_info_leak(base):
    out = []
    try:
        html = web_req(base).text
        emails = set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html))
        phones = set(re.findall(r"(?:\+62|0)8[0-9]{7,11}", html))
        comments = re.findall(r"<!--(.*?)-->", html, re.S)
        if emails:
            out.append({
                "category": "leak", "severity": "low",
                "title": f"{len(emails)} email di halaman",
                "detail": ", ".join(list(emails)[:5]),
                "evidence": ",".join(list(emails)[:5]),
            })
        if phones:
            out.append({
                "category": "leak", "severity": "low",
                "title": f"{len(phones)} nomor telepon",
                "detail": ", ".join(list(phones)[:5]),
                "evidence": ",".join(list(phones)[:5]),
            })
        for c in comments[:5]:
            if any(k in c.lower() for k in ("password", "secret", "api", "token")):
                out.append({
                    "category": "leak", "severity": "high",
                    "title": "Komentar HTML mencurigakan",
                    "detail": c.strip()[:100], "evidence": c.strip()[:100],
                })
    except Exception:
        pass
    return out


def check_redirect(base):
    out = []
    try:
        r = web_req(base)
        chain = [h.url for h in r.history] + [r.url]
        if len(chain) > 1:
            out.append({
                "category": "redirect", "severity": "info",
                "title": f"{len(chain)-1} redirect",
                "detail": " -> ".join(chain),
                "evidence": chain[-1],
            })
        for u in chain:
            if u.startswith("http://") and urlparse(base).scheme == "https":
                out.append({
                    "category": "redirect", "severity": "medium",
                    "title": "HTTPS ke HTTP redirect",
                    "detail": u, "evidence": u,
                })
    except Exception:
        pass
    return out


def cmd_attack(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "-"

    console.rule(f"[bold red]STRONG Self Audit: {url}[/bold red]")
    db = init_db(args)

    all_findings = []

    console.rule("[bold cyan]1) Headers[/bold cyan]")
    hf = check_headers(url)
    all_findings += hf

    console.rule("[bold cyan]2) TLS[/bold cyan]")
    all_findings += check_tls(url)

    console.rule("[bold cyan]3) Exposed Files[/bold cyan]")
    all_findings += check_exposed(url)

    console.rule("[bold cyan]4) Methods[/bold cyan]")
    all_findings += check_methods(url)

    console.rule("[bold cyan]5) CORS[/bold cyan]")
    all_findings += check_cors(url)

    console.rule("[bold cyan]6) Cookies[/bold cyan]")
    all_findings += check_cookies(url)

    console.rule("[bold cyan]7) Forms & JS[/bold cyan]")
    ff, fc, ic = check_forms(url)
    all_findings += ff

    console.rule("[bold cyan]8) Info Leak[/bold cyan]")
    all_findings += check_info_leak(url)

    console.rule("[bold cyan]9) Redirect Chain[/bold cyan]")
    all_findings += check_redirect(url)

    # Summary table
    sev_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    t = Table(title=f"Findings ({len(all_findings)})", box=box.ROUNDED)
    t.add_column("Severity", style="bold")
    t.add_column("Category", style="cyan")
    t.add_column("Title")
    t.add_column("Detail", style="dim")
    for f in all_findings:
        sev = f.get("severity", "info")
        sev_count[sev] = sev_count.get(sev, 0) + 1
        color = {"critical": "red", "high": "red", "medium": "yellow",
                 "low": "green", "info": "dim"}.get(sev, "white")
        t.add_row(f"[{color}]{sev}[/{color}]", f["category"],
                  f["title"], (f.get("detail") or "")[:60])
    console.print(t)

    console.print(Panel.fit(
        "Critical: {c}\nHigh: {h}\nMedium: {m}\nLow: {l}\nInfo: {i}".format(
            c=sev_count["critical"], h=sev_count["high"],
            m=sev_count["medium"], l=sev_count["low"], i=sev_count["info"],
        ),
        title="Severity Summary",
    ))

    if db:
        status_code = 0
        server = "-"
        powered_by = "-"
        headers_snapshot = {}
        try:
            r = web_req(url)
            status_code = r.status_code
            headers_snapshot = {k.lower(): v for k, v in r.headers.items()}
            server = headers_snapshot.get("server", "-")
            powered_by = headers_snapshot.get("x-powered-by", "-")
        except Exception:
            pass
        exposed = [f["evidence"] for f in all_findings if f["category"] == "exposed"]
        db.save_web_scan(
            url, scheme, host, status_code, server, powered_by,
            headers_snapshot, exposed, fc, ic,
            len(all_findings), sev_count["critical"] + sev_count["high"],
        )
        added = db.save_web_findings(url, all_findings)
        db.log_scan(url, "attack-strong", added)
        console.print(f"[green]Saved {added} findings ke loot.db[/green]")
        db.close()


# ===================== LOOT =====================
def cmd_loot(args):
    db = init_db(args)
    if not db:
        console.print("[red]db.py tidak ditemukan[/red]")
        return

    raw = getattr(args, "target", None)
    target_filter = raw.strip() if raw else None

    if args.action == "stats":
        s = db.stats()
        console.print(Panel.fit(
            "\n".join(f"[bold]{k:14}[/bold] {v}" for k, v in s.items()),
            title="Stats",
        ))

    elif args.action == "web":
        sql = ("SELECT target, scheme, host, status_code, server, "
               "findings_count, critical_count, scanned_at FROM web_loot")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(target) LIKE ?"
            params = (f"%{target_filter.lower()}%",)
        sql += " ORDER BY scanned_at DESC"
        rows = db.query(sql, params)
        t = Table(title=f"Web Loot ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Scheme", "Host", "Status", "Server",
                    "Findings", "High/Crit", "When"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["target"], r["scheme"] or "-", r["host"] or "-",
                      str(r["status_code"]), r["server"] or "-",
                      str(r["findings_count"]), str(r["critical_count"]),
                      r["scanned_at"][:16])
        console.print(t)

    elif args.action == "web-findings":
        sql = ("SELECT target, severity, category, title, detail "
               "FROM web_findings")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(target) LIKE ?"
            params = (f"%{target_filter.lower()}%",)
        sql += " ORDER BY id DESC LIMIT 100"
        rows = db.query(sql, params)
        t = Table(title=f"Web Findings ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Severity", "Category", "Title", "Detail"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["target"], r["severity"], r["category"],
                      r["title"], (r["detail"] or "")[:60])
        console.print(t)

    elif args.action == "targets":
        rows = db.query(
            "SELECT username, name, followers, public_repos, scanned_at "
            "FROM targets ORDER BY scanned_at DESC"
        )
        t = Table(title="Targets", box=box.ROUNDED)
        for col in ("Username", "Name", "Followers", "Repos", "Scanned"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"] or "-",
                      str(r["followers"]), str(r["public_repos"]),
                      r["scanned_at"][:16])
        console.print(t)

    elif args.action == "secrets":
        rows = db.query(
            "SELECT s.repo, s.file_path, s.secret_type, s.match_snippet, "
            "t.username FROM secrets s JOIN targets t ON t.id = s.target_id "
            "ORDER BY s.found_at DESC"
        )
        t = Table(title=f"Secrets ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "File", "Type", "Match"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["repo"], r["file_path"],
                      r["secret_type"], r["match_snippet"])
        console.print(t)

    elif args.action == "emails":
        rows = db.query(
            "SELECT t.username, e.email, e.source FROM emails e "
            "JOIN targets t ON t.id = e.target_id"
        )
        t = Table(title=f"Emails ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Email", "Source"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["email"], r["source"])
        console.print(t)

    elif args.action == "repos":
        rows = db.query(
            "SELECT t.username, r.name, r.language, r.stars, r.forks "
            "FROM repos r JOIN targets t ON t.id = r.target_id "
            "ORDER BY r.stars DESC"
        )
        t = Table(title=f"Repos ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "Language", "Stars", "Forks"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"], r["language"] or "-",
                      str(r["stars"]), str(r["forks"]))
        console.print(t)

    elif args.action == "export":
        data = {
            "exported_at": datetime.now().isoformat(),
            "targets": db.query("SELECT * FROM targets"),
            "repos": db.query("SELECT * FROM repos"),
            "secrets": db.query("SELECT * FROM secrets"),
            "emails": db.query("SELECT * FROM emails"),
            "web_loot": db.query("SELECT * FROM web_loot"),
            "web_findings": db.query("SELECT * FROM web_findings"),
        }
        out = args.output or "loot_export.json"
        Path(out).write_text(json.dumps(data, indent=2, default=str))
        console.print(f"[green]Exported ke {out}[/green]")

    elif args.action == "query":
        if not args.sql:
            console.print("[red]--sql wajib[/red]")
            return
        rows = db.query(args.sql)
        if not rows:
            console.print("[yellow]0 rows[/yellow]")
            return
        t = Table(box=box.ROUNDED)
        for col in rows[0].keys():
            t.add_column(col)
        for r in rows:
            t.add_row(*[str(v) for v in r.values()])
        console.print(t)

    elif args.action == "log":
        rows = db.query(
            "SELECT target, command, findings_count, scanned_at "
            "FROM scan_log ORDER BY scanned_at DESC LIMIT 50"
        )
        t = Table(title="Log", box=box.ROUNDED)
        for col in ("Target", "Command", "Findings", "When"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["target"], r["command"],
                      str(r["findings_count"]), r["scanned_at"][:16])
        console.print(t)

    elif args.action == "clear":
        for tbl in ("secrets", "emails", "repos", "targets",
                    "scan_log", "web_loot", "web_findings"):
            db.conn.execute(f"DELETE FROM {tbl}")
        db.conn.commit()
        console.print("[green]DB dibersihkan.[/green]")

    db.close()


# ===================== MAIN =====================
def main():
    p = argparse.ArgumentParser(
        description="GH-Recon v8 — GitHub Recon + Strong Self Web Audit",
    )
    p.add_argument("--token", help="GitHub token")
    p.add_argument("--db", help="Path loot.db (default: loot.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    at = sub.add_parser("attack", help="Audit kuat website sendiri (http/https)")
    at.add_argument("url", help="URL website sendiri")
    at.add_argument("--i-own-this", action="store_true",
                    help="Konfirmasi pemilik domain remote")
    at.set_defaults(func=cmd_attack)

    lt = sub.add_parser("loot", help="Query loot DB")
    lt.add_argument("action", choices=[
        "stats", "targets", "repos", "secrets", "emails",
        "web", "web-findings", "export", "query", "log", "clear"
    ])
    lt.add_argument("--target", help="Filter (username atau URL http/https)")
    lt.add_argument("--sql", help="Raw SQL")
    lt.add_argument("--output", help="Output file")
    lt.set_defaults(func=cmd_loot)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

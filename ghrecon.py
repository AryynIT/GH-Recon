#!/usr/bin/env python3
"""
GH-Recon v8 - Full GitHub Recon + Self Web Audit + Stress Test (Down)
Hanya untuk localhost / IP lokal / website milik sendiri.
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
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
except Exception:
    LootDB = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
console = Console()
API = "https://api.github.com"

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret": r"aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    "Google API": r"AIza[0-9A-Za-z\-_]{35}",
    "Private Key": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "JWT": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Stripe Key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9]{20,}['\"]",
    "Password": r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]",
    "DB URL": r"(?i)(mysql|postgres|mongodb)://[^\s'\"<>]+",
}

WEB_UA = "GHRecon-SelfAudit/1.0"


def expand_short_url(url):
    try:
        r = requests.head(url, allow_redirects=True, timeout=10)
        return r.url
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

    m = re.match(r"(?:https?://)?gist\.github\.com/([^/]+)", value)
    if m:
        return m.group(1), None

    value = re.sub(r"^https?://", "", value)
    value = re.sub(r"^www\.", "", value)
    value = re.sub(r"^github\.com/", "", value)
    value = value.split("?")[0].split("#")[0]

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
    if not LootDB:
        return None
    return LootDB(getattr(args, "db", None))


def scan_repo_for_secrets(owner, name, branch, token, max_files=100):
    findings = []
    tree = fetch(f"{API}/repos/{owner}/{name}/git/trees/{branch}?recursive=1", token)
    if not tree or "tree" not in tree:
        return findings

    suspicious = [
        f for f in tree["tree"]
        if f["type"] == "blob"
        and f["path"].endswith((
            ".env", ".txt", ".json", ".yml", ".yaml",
            ".py", ".js", ".ts", ".php", ".java", ".go",
            ".rb", ".sh", ".xml", ".ini", ".cfg", ".conf", ".md"
        ))
        and f.get("size", 0) < 200_000
    ]

    for f in suspicious[:max_files]:
        try:
            rr = requests.get(
                f"https://raw.githubusercontent.com/{owner}/{name}/{branch}/{f['path']}",
                timeout=10,
            )
            content = rr.text if rr.status_code == 200 else ""
        except Exception:
            continue

        for label, pattern in SECRET_PATTERNS.items():
            for m in re.finditer(pattern, content):
                findings.append({
                    "repo": name,
                    "file": f["path"],
                    "type": label,
                    "match": m.group(0)[:80],
                    "url": f"https://github.com/{owner}/{name}/blob/{branch}/{f['path']}",
                })
                break
    return findings


def is_private_or_local(host):
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    if host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def web_req(url, **kw):
    kw.setdefault("timeout", 12)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    kw.setdefault("headers", {"User-Agent": WEB_UA})
    return requests.get(url, **kw)


def web_guard(url, allow_remote=False):
    host = urlparse(url).hostname or ""
    if is_private_or_local(host):
        return
    if not allow_remote:
        console.print(
            "[red]Target publik. Kalau website/domain ini milikmu sendiri, "
            "pakai --i-own-this.[/red]"
        )
        sys.exit(1)
    console.print(f"[yellow]Remote target: {host} (konfirmasi pemilik sendiri)[/yellow]")


def web_check_headers(base):
    console.rule("[bold cyan]Security Headers[/bold cyan]")
    try:
        r = web_req(base)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        return

    h = {k.lower(): v for k, v in r.headers.items()}
    expected = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }
    t = Table(box=box.ROUNDED)
    t.add_column("Header", style="cyan")
    t.add_column("Status")
    t.add_column("Value", style="dim")
    score = 0
    for k, label in expected.items():
        if k in h:
            score += 1
            t.add_row(label, "[green]ADA[/green]", h[k][:60])
        else:
            t.add_row(label, "[red]MISSING[/red]", "-")
    console.print(t)
    console.print(Panel.fit(
        f"Score: {score}/{len(expected)}\n"
        f"Server: {h.get('server', '-')}\n"
        f"Status: {r.status_code}",
        title="Summary",
    ))


def web_check_tls(base):
    console.rule("[bold cyan]TLS[/bold cyan]")
    u = urlparse(base)
    if u.scheme != "https":
        console.print("[yellow]Bukan HTTPS, skip.[/yellow]")
        return
    host, port = u.hostname, u.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                console.print(Panel.fit(
                    f"Protocol: {ss.version()}\n"
                    f"Issuer: {dict(x[0] for x in cert.get('issuer', []))}\n"
                    f"Valid until: {cert.get('notAfter', '-')}",
                    title="TLS Info",
                ))
    except Exception as e:
        console.print(f"[red]TLS error: {e}[/red]")


def web_check_exposed(base):
    console.rule("[bold red]Exposed Files[/bold red]")
    paths = [
        "/.git/HEAD", "/.env", "/config.php", "/wp-config.php",
        "/robots.txt", "/sitemap.xml", "/backup.zip", "/db.sql",
        "/phpinfo.php", "/.htaccess",
    ]
    t = Table(box=box.ROUNDED)
    t.add_column("Path", style="cyan")
    t.add_column("Status")
    t.add_column("Size", style="dim")

    for p in paths:
        try:
            r = web_req(urljoin(base, p))
            if r.status_code == 200:
                t.add_row(p, "[red]200 OPEN[/red]", str(len(r.content)))
            elif r.status_code in (301, 302):
                t.add_row(p, f"[yellow]{r.status_code}[/yellow]",
                          r.headers.get("Location", "-")[:40])
            else:
                t.add_row(p, f"[dim]{r.status_code}[/dim]", "-")
        except Exception as e:
            t.add_row(p, "[red]ERR[/red]", str(e)[:30])
    console.print(t)


def web_check_methods(base):
    console.rule("[bold cyan]HTTP Methods (OPTIONS)[/bold cyan]")
    try:
        r = requests.options(base, timeout=10, verify=False,
                             headers={"User-Agent": WEB_UA})
        allow = r.headers.get("Allow", r.headers.get("allow", "-"))
        console.print(Panel.fit(
            f"Status: {r.status_code}\nAllow: {allow}",
            title="OPTIONS",
        ))
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


def cmd_attack(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)
    console.rule(f"[bold red]Self Web Audit: {url}[/bold red]")
    web_check_headers(url)
    web_check_tls(url)
    web_check_exposed(url)
    web_check_methods(url)
    console.print(Panel.fit("Audit selesai.", title="Done"))


def cmd_down(args):
    url = args.url
    web_guard(url, allow_remote=args.i_own_this)

    threads = args.threads
    duration = args.duration
    method = args.method.upper()

    console.rule(f"[bold red]STRESS TEST (DOWN): {url}[/bold red]")
    console.print(
        f"Threads: [bold]{threads}[/bold] | Duration: [bold]{duration}s[/bold] | "
        f"Method: [bold]{method}[/bold]\n"
        "[dim]Mulai dalam 3 detik... (Ctrl+C untuk stop)[/dim]"
    )
    time.sleep(3)

    stop_event = threading.Event()
    stats = {"ok": 0, "err": 0, "timeout": 0}
    lock = threading.Lock()

    def worker():
        sess = requests.Session()
        while not stop_event.is_set():
            try:
                if method == "GET":
                    sess.get(url, timeout=5, verify=False)
                elif method == "POST":
                    sess.post(url, data={"x": "A" * 1024}, timeout=5, verify=False)
                elif method == "HEAD":
                    sess.head(url, timeout=5, verify=False)
                with lock:
                    stats["ok"] += 1
            except requests.Timeout:
                with lock:
                    stats["timeout"] += 1
            except Exception:
                with lock:
                    stats["err"] += 1

    threads_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads_list.append(t)

    start = time.time()
    try:
        while time.time() - start < duration:
            elapsed = int(time.time() - start)
            with lock:
                console.print(
                    f"[dim][{elapsed}s] ok={stats['ok']} err={stats['err']} "
                    f"timeout={stats['timeout']}[/dim]",
                    end="\r",
                )
            time.sleep(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Dihentikan manual.[/yellow]")

    stop_event.set()
    for t in threads_list:
        t.join(timeout=2)

    console.print("\n")
    console.print(Panel.fit(
        f"Request sukses: [green]{stats['ok']}[/green]\n"
        f"Error: [red]{stats['err']}[/red]\n"
        f"Timeout: [yellow]{stats['timeout']}[/yellow]",
        title="Stress Test Result",
    ))


def cmd_enum(args):
    owner, repo = parse_target(args.username)
    db = init_db(args)

    if repo:
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        console.print(f"[green]{r['full_name']}[/green] | Stars: {r['stargazers_count']}")
        return

    u = fetch(f"{API}/users/{owner}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return

    if db:
        tid = db.upsert_target(u)
        repos = get_user_repos(owner, args.token)
        db.save_repos(tid, repos)
        db.log_scan(owner, "enum", len(repos))
        db.close()

    console.print(f"[green]@{u['login']}[/green] | Repos: {u['public_repos']} | Followers: {u['followers']}")


def cmd_secrets(args):
    owner, repo = parse_target(args.username)
    console.rule(f"[bold red]Secret Scan: {args.username}[/bold red]")
    findings = []
    if repo:
        r = fetch(f"{API}/repos/{owner}/{repo}", args.token)
        if not r:
            console.print("[red]Repo tidak ditemukan[/red]")
            return
        findings.extend(scan_repo_for_secrets(owner, repo, r["default_branch"], args.token))
    else:
        repos = get_user_repos(owner, args.token, limit=30)
        for r in repos:
            if r["fork"] and not args.include_forks:
                continue
            findings.extend(scan_repo_for_secrets(
                r["owner"]["login"], r["name"], r["default_branch"], args.token
            ))
    if not findings:
        console.print("[green]Tidak ada secret terdeteksi.[/green]")
        return
    t = Table(box=box.ROUNDED)
    for c in ("Repo", "File", "Type", "Match"):
        t.add_column(c)
    for f in findings[:50]:
        t.add_row(f["repo"], f["file"], f["type"], f["match"])
    console.print(t)


def cmd_emails(args):
    owner, _ = parse_target(args.username)
    console.rule(f"[bold cyan]Email Leak: {owner}[/bold cyan]")
    repos = get_user_repos(owner, args.token, limit=30)
    emails = set()
    for r in repos:
        commits = fetch(f"{API}/repos/{r['owner']['login']}/{r['name']}/commits?author={owner}&per_page=100", args.token)
        if not commits:
            continue
        for c in commits:
            if isinstance(c, dict) and "commit" in c:
                e = c["commit"]["author"].get("email")
                if e:
                    emails.add(e)
    if emails:
        console.print("\n".join(sorted(emails)))
    else:
        console.print("[yellow]Tidak ada email.[/yellow]")


def cmd_loot(args):
    db = init_db(args)
    if not db:
        console.print("[red]db.py tidak ditemukan[/red]")
        return
    if args.action == "stats":
        console.print(db.stats())
    elif args.action == "targets":
        for r in db.query("SELECT username, name FROM targets"):
            console.print(r)
    elif args.action == "log":
        for r in db.query("SELECT target, command, findings_count, scanned_at FROM scan_log"):
            console.print(r)
    elif args.action == "clear":
        for tbl in ("secrets", "emails", "repos", "targets", "scan_log"):
            db.conn.execute(f"DELETE FROM {tbl}")
        db.conn.commit()
        console.print("[green]DB dibersihkan.[/green]")
    db.close()


def main():
    p = argparse.ArgumentParser(description="GH-Recon v8")
    p.add_argument("--token")
    p.add_argument("--db")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enum")
    e.add_argument("username")
    e.set_defaults(func=cmd_enum)

    s = sub.add_parser("secrets")
    s.add_argument("username")
    s.add_argument("--include-forks", action="store_true")
    s.set_defaults(func=cmd_secrets)

    em = sub.add_parser("emails")
    em.add_argument("username")
    em.set_defaults(func=cmd_emails)

    a = sub.add_parser("attack")
    a.add_argument("url")
    a.add_argument("--i-own-this", action="store_true")
    a.set_defaults(func=cmd_attack)

    dn = sub.add_parser("down")
    dn.add_argument("url")
    dn.add_argument("--threads", type=int, default=300)
    dn.add_argument("--duration", type=int, default=60)
    dn.add_argument("--method", choices=["GET", "POST", "HEAD"], default="GET")
    dn.add_argument("--i-own-this", action="store_true")
    dn.set_defaults(func=cmd_down)

    lt = sub.add_parser("loot")
    lt.add_argument("action", choices=["stats", "targets", "log", "clear"])
    lt.set_defaults(func=cmd_loot)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

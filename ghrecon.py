#!/usr/bin/env python3
"""
GH-Recon — GitHub Reconnaissance Tool
Untuk bug bounty & security research (authorized only).
"""

import argparse
import re
import sys
import time
import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

API = "https://api.github.com"
console = Console()

# Regex patterns untuk secret detection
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


def headers(token=None):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def fetch(url, token=None):
    try:
        r = requests.get(url, headers=headers(token), timeout=20)
        if r.status_code == 403:
            console.print("[yellow]⚠️ Rate limit. Pakai --token atau tunggu.[/yellow]")
            return None
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        console.print(f"[red]Error: {e}[/red]")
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


# ===================== COMMANDS =====================

def cmd_enum(args):
    """Enumerasi profil & repos user."""
    user = args.username
    console.rule(f"[bold cyan]🔎 Enumerating @{user}[/bold cyan]")

    u = fetch(f"{API}/users/{user}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return

    console.print(Panel.fit(
        f"[bold]{u['name'] or u['login']}[/bold] (@{u['login']})\n"
        f"Bio: {u.get('bio') or '-'}\n"
        f"Email (public): [yellow]{u.get('email') or '-'}[/yellow]\n"
        f"Company: {u.get('company') or '-'}\n"
        f"Location: {u.get('location') or '-'}\n"
        f"Twitter: {u.get('twitter_username') or '-'}\n"
        f"Blog: {u.get('blog') or '-'}\n"
        f"Followers: {u['followers']} | Repos: {u['public_repos']}",
        title="👤 Profile",
    ))

    repos = get_user_repos(user, args.token)
    t = Table(title="📦 Repos", box=box.ROUNDED)
    t.add_column("Nama", style="cyan")
    t.add_column("Language", style="magenta")
    t.add_column("⭐", style="yellow")
    t.add_column("Fork?", style="green")
    t.add_column("Updated", style="dim")

    for r in repos[:30]:
        t.add_row(
            r["name"],
            r.get("language") or "-",
            str(r["stargazers_count"]),
            "yes" if r["fork"] else "no",
            r["updated_at"][:10],
        )
    console.print(t)


def cmd_secret_scan(args):
    """Scan repo user untuk secret yang ter-expose."""
    user = args.username
    console.rule(f"[bold red]🔐 Secret Scan: @{user}[/bold red]")

    repos = get_user_repos(user, args.token, limit=50)
    if not repos:
        return

    console.print(f"[dim]Scanning {len(repos)} repos...[/dim]")
    findings = []

    for repo in repos:
        # Skip forks (kecuali diminta)
        if repo["fork"] and not args.include_forks:
            continue

        # Ambil default branch
        owner, name = repo["owner"]["login"], repo["name"]
        console.print(f"  [dim]→ {name}[/dim]", end="\r")

        # Ambil daftar file via git trees
        tree = fetch(
            f"{API}/repos/{owner}/{name}/git/trees/{repo['default_branch']}?recursive=1",
            args.token,
        )
        if not tree or "tree" not in tree:
            continue

        # Filter file yang bisa di-scan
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

        for f in suspicious[:100]:
            raw = fetch(
                f"https://raw.githubusercontent.com/{owner}/{name}/"
                f"{repo['default_branch']}/{f['path']}",
                args.token,
            )
            if isinstance(raw, dict):  # raw file content bukan JSON
                continue
            # fetch raw returns text; pakai requests langsung
            try:
                rr = requests.get(
                    f"https://raw.githubusercontent.com/{owner}/{name}/"
                    f"{repo['default_branch']}/{f['path']}",
                    timeout=10,
                )
                content = rr.text if rr.status_code == 200 else ""
            except Exception:
                continue

            for label, pattern in SECRET_PATTERNS.items():
                for m in re.finditer(pattern, content):
                    snippet = m.group(0)[:80]
                    findings.append({
                        "repo": name,
                        "file": f["path"],
                        "type": label,
                        "match": snippet,
                        "url": f"https://github.com/{owner}/{name}/blob/"
                               f"{repo['default_branch']}/{f['path']}",
                    })
                    break  # 1 match per pattern per file

    if not findings:
        console.print("[green]✅ Tidak ada secret terdeteksi.[/green]")
        return

    t = Table(title=f"🚨 {len(findings)} Potensi Secret", box=box.ROUNDED)
    t.add_column("Repo", style="cyan")
    t.add_column("File", style="yellow")
    t.add_column("Type", style="red")
    t.add_column("Match", style="dim")
    for f in findings[:50]:
        t.add_row(f["repo"], f["file"], f["type"], f["match"])
    console.print(t)

    # Simpan ke file
    with open(f"secrets_{user}.txt", "w") as fp:
        for f in findings:
            fp.write(f"{f['type']} | {f['repo']}/{f['file']}\n{f['url']}\n\n")
    console.print(f"[green]💾 Disimpan ke secrets_{user}.txt[/green]")


def cmd_emails(args):
    """Extract email dari commits user."""
    user = args.username
    console.rule(f"[bold cyan]📧 Email & Identity Leak: @{user}[/bold cyan]")

    repos = get_user_repos(user, args.token, limit=30)
    emails, names = set(), set()

    for repo in repos:
        owner, name = repo["owner"]["login"], repo["name"]
        commits = fetch(
            f"{API}/repos/{owner}/{name}/commits?author={user}&per_page=100",
            args.token,
        )
        if not commits:
            continue
        for c in commits:
            if isinstance(c, dict) and "commit" in c:
                author = c["commit"]["author"]
                if author.get("email"):
                    emails.add(author["email"])
                if author.get("name"):
                    names.add(author["name"])

    if names:
        console.print(Panel.fit(
            "[bold]Nama yang muncul di commits:[/bold]\n" +
            "\n".join(f"  • {n}" for n in sorted(names)),
            title="👤 Identity",
        ))
    if emails:
        console.print(Panel.fit(
            "[bold]Email yang ter-expose:[/bold]\n" +
            "\n".join(f"  • {e}" for e in sorted(emails)),
            title="📧 Emails",
        ))
        with open(f"emails_{user}.txt", "w") as fp:
            fp.write("\n".join(sorted(emails)))
        console.print(f"[green]💾 Disimpan ke emails_{user}.txt[/green]")
    else:
        console.print("[yellow]Tidak ada email ter-expose.[/yellow]")


def cmd_search_leaks(args):
    """Cari repo publik yang bocorin token/secret."""
    q = args.query
    console.rule(f"[bold red]🔍 Search Leaks: '{q}'[/bold red]")

    data = fetch(
        f"{API}/search/code?q={requests.utils.quote(q)}+in:file&per_page={args.limit}",
        args.token,
    )
    if not data:
        return

    t = Table(box=box.ROUNDED)
    t.add_column("Repo", style="cyan")
    t.add_column("File", style="yellow")
    t.add_column("Link", style="blue")
    for item in data.get("items", []):
        t.add_row(
            item["repository"]["full_name"],
            item["name"],
            item["html_url"][:60],
        )
    console.print(t)
    console.print(f"[dim]Total: {data.get('total_count', 0)} hasil[/dim]")


def cmd_org(args):
    """Enumerasi member & repo org."""
    org = args.org
    console.rule(f"[bold cyan]🏢 Enumerating Org: {org}[/bold cyan]")

    members = fetch(f"{API}/orgs/{org}/public_members?per_page=100", args.token) or []
    if members:
        console.print(f"[bold]Public members ({len(members)}):[/bold]")
        for m in members[:50]:
            console.print(f"  • [cyan]{m['login']}[/cyan]")

    repos = fetch(f"{API}/orgs/{org}/repos?per_page=100&sort=updated", args.token) or []
    t = Table(title=f"Repos ({len(repos)})", box=box.ROUNDED)
    t.add_column("Nama", style="cyan")
    t.add_column("Language", style="magenta")
    t.add_column("⭐", style="yellow")
    t.add_column("Visibility", style="green")
    for r in repos[:30]:
        t.add_row(
            r["name"],
            r.get("language") or "-",
            str(r["stargazers_count"]),
            "public",
        )
    console.print(t)


def cmd_dork(args):
    """Generate Google dork URLs untuk repo target."""
    user = args.username
    console.rule(f"[bold yellow]🎯 Google Dorks for @{user}[/bold yellow]")

    dorks = [
        f"site:github.com/{user} password",
        f"site:github.com/{user} api_key",
        f"site:github.com/{user} token",
        f"site:github.com/{user} .env",
        f"site:github.com/{user} secret",
        f"site:github.com/{user} private",
        f"site:github.com/{user} config",
        f"site:github.com/{user} credentials",
        f"site:github.com/{user} aws",
        f"site:github.com/{user} database",
    ]

    for d in dorks:
        url = f"https://www.google.com/search?q={requests.utils.quote(d)}"
        console.print(f"[cyan]{d}[/cyan]\n  [dim]{url}[/dim]\n")


# ===================== MAIN =====================

def main():
    p = argparse.ArgumentParser(
        description="🕵️ GH-Recon — GitHub Recon Tool (authorized use only)",
    )
    p.add_argument("--token", help="GitHub token (disarankan, hindari rate limit)")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("enum", help="Enumerasi user & repos")
    e.add_argument("username")
    e.set_defaults(func=cmd_enum)

    s = sub.add_parser("secrets", help="Scan secret di repo user")
    s.add_argument("username")
    s.add_argument("--include-forks", action="store_true")
    s.set_defaults(func=cmd_secret_scan)

    em = sub.add_parser("emails", help="Extract email dari commits")
    em.add_argument("username")
    em.set_defaults(func=cmd_emails)

    sl = sub.add_parser("search", help="Search code leaks")
    sl.add_argument("query")
    sl.add_argument("--limit", type=int, default=20)
    sl.set_defaults(func=cmd_search_leaks)

    o = sub.add_parser("org", help="Enumerasi org")
    o.add_argument("org")
    o.set_defaults(func=cmd_org)

    d = sub.add_parser("dork", help="Generate Google dorks")
    d.add_argument("username")
    d.set_defaults(func=cmd_dork)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

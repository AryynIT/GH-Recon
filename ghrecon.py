# --- TAMBAHAN IMPORT ---
from db import LootDB
import json
from datetime import datetime


# --- INIT DB helper (taruh setelah console = Console()) ---
def init_db(args):
    db = LootDB(getattr(args, "db", None))
    return db


# --- UPDATE cmd_enum: simpan ke DB ---
def cmd_enum(args):
    user = args.username
    db = init_db(args)
    console.rule(f"[bold cyan]🔎 Enumerating @{user}[/bold cyan]")

    u = fetch(f"{API}/users/{user}", args.token)
    if not u:
        console.print("[red]User tidak ditemukan[/red]")
        return

    tid = db.upsert_target(u)
    repos = get_user_repos(user, args.token)
    db.save_repos(tid, repos)
    db.log_scan(user, "enum", len(repos))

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

    t = Table(title=f"📦 Repos ({len(repos)})", box=box.ROUNDED)
    t.add_column("Nama", style="cyan")
    t.add_column("Language", style="magenta")
    t.add_column("⭐", style="yellow")
    t.add_column("Fork?", style="green")
    t.add_column("Updated", style="dim")
    for r in repos[:30]:
        t.add_row(
            r["name"], r.get("language") or "-",
            str(r["stargazers_count"]),
            "yes" if r["fork"] else "no",
            r["updated_at"][:10],
        )
    console.print(t)
    console.print(f"[green]💾 Saved ke loot.db (target_id={tid}, {len(repos)} repos)[/green]")


# --- UPDATE cmd_secret_scan: simpan findings ---
def cmd_secret_scan(args):
    user = args.username
    db = init_db(args)
    console.rule(f"[bold red]🔐 Secret Scan: @{user}[/bold red]")

    u = fetch(f"{API}/users/{user}", args.token)
    tid = db.upsert_target(u) if u else db.get_target_id(user)
    if not tid:
        console.print("[red]Scan enum dulu atau user tidak ada.[/red]")
        return

    repos = get_user_repos(user, args.token, limit=50)
    if not repos:
        return

    db.save_repos(tid, repos)
    console.print(f"[dim]Scanning {len(repos)} repos...[/dim]")
    findings = []

    for repo in repos:
        if repo["fork"] and not args.include_forks:
            continue
        owner, name = repo["owner"]["login"], repo["name"]
        console.print(f"  [dim]→ {name}[/dim]", end="\r")

        tree = fetch(
            f"{API}/repos/{owner}/{name}/git/trees/{repo['default_branch']}?recursive=1",
            args.token,
        )
        if not tree or "tree" not in tree:
            continue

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
                    findings.append({
                        "repo": name,
                        "file": f["path"],
                        "type": label,
                        "match": m.group(0)[:80],
                        "url": f"https://github.com/{owner}/{name}/blob/"
                               f"{repo['default_branch']}/{f['path']}",
                    })
                    break

    if not findings:
        console.print("[green]✅ Tidak ada secret terdeteksi.[/green]")
        db.log_scan(user, "secrets", 0)
        return

    added = db.save_secrets(tid, findings)
    db.log_scan(user, "secrets", added)

    t = Table(title=f"🚨 {len(findings)} Potensi Secret", box=box.ROUNDED)
    t.add_column("Repo", style="cyan")
    t.add_column("File", style="yellow")
    t.add_column("Type", style="red")
    t.add_column("Match", style="dim")
    for f in findings[:50]:
        t.add_row(f["repo"], f["file"], f["type"], f["match"])
    console.print(t)
    console.print(f"[green]💾 {added} baru disimpan ke loot.db[/green]")


# --- UPDATE cmd_emails: simpan email ---
def cmd_emails(args):
    user = args.username
    db = init_db(args)
    console.rule(f"[bold cyan]📧 Email & Identity Leak: @{user}[/bold cyan]")

    u = fetch(f"{API}/users/{user}", args.token)
    tid = db.upsert_target(u) if u else db.get_target_id(user)
    if not tid:
        console.print("[red]User tidak ditemukan.[/red]")
        return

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
        added = db.save_emails(tid, list(emails))
        db.log_scan(user, "emails", added)
        console.print(Panel.fit(
            "[bold]Email yang ter-expose:[/bold]\n" +
            "\n".join(f"  • {e}" for e in sorted(emails)),
            title="📧 Emails",
        ))
        console.print(f"[green]💾 {added} email baru disimpan ke loot.db[/green]")
    else:
        console.print("[yellow]Tidak ada email ter-expose.[/yellow]")


# --- COMMAND BARU: loot ---
def cmd_loot(args):
    """Query loot database."""
    db = init_db(args)

    if args.action == "stats":
        s = db.stats()
        console.print(Panel.fit(
            "\n".join(f"[bold]{k:12}[/bold] {v}" for k, v in s.items()),
            title="📊 Loot DB Stats",
        ))

    elif args.action == "targets":
        rows = db.query("""
            SELECT username, name, followers, public_repos, scanned_at
            FROM targets ORDER BY scanned_at DESC
        """)
        t = Table(title="🎯 Targets", box=box.ROUNDED)
        for col in ("Username", "Name", "Followers", "Repos", "Scanned"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"] or "-",
                      str(r["followers"]), str(r["public_repos"]),
                      r["scanned_at"][:16])
        console.print(t)

    elif args.action == "secrets":
        sql = """
            SELECT s.repo, s.file_path, s.secret_type, s.match_snippet,
                   s.found_at, t.username
            FROM secrets s JOIN targets t ON t.id = s.target_id
        """
        params = ()
        if args.target:
            sql += " WHERE t.username = ?"
            params = (args.target,)
        sql += " ORDER BY s.found_at DESC"
        rows = db.query(sql, params)

        t = Table(title=f"🔐 Secrets ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "File", "Type", "Match"):
            t.add_column(col, style="cyan" if col == "Repo" else None)
        for r in rows:
            t.add_row(r["username"], r["repo"], r["file_path"],
                      r["secret_type"], r["match_snippet"])
        console.print(t)

    elif args.action == "emails":
        sql = """
            SELECT t.username, e.email, e.source, e.found_at
            FROM emails e JOIN targets t ON t.id = e.target_id
        """
        params = ()
        if args.target:
            sql += " WHERE t.username = ?"
            params = (args.target,)
        rows = db.query(sql, params)
        t = Table(title=f"📧 Emails ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Email", "Source", "Found"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["email"], r["source"],
                      r["found_at"][:16])
        console.print(t)

    elif args.action == "repos":
        sql = """
            SELECT t.username, r.name, r.language, r.stars, r.forks, r.is_fork
            FROM repos r JOIN targets t ON t.id = r.target_id
        """
        params = ()
        if args.target:
            sql += " WHERE t.username = ?"
            params = (args.target,)
        sql += " ORDER BY r.stars DESC"
        rows = db.query(sql, params)
        t = Table(title=f"📦 Repos ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "Language", "⭐", "🍴", "Fork"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["name"], r["language"] or "-",
                      str(r["stars"]), str(r["forks"]),
                      "yes" if r["is_fork"] else "no")
        console.print(t)

    elif args.action == "export":
        data = {
            "exported_at": datetime.now().isoformat(),
            "targets": db.query("SELECT * FROM targets"),
            "repos": db.query("SELECT * FROM repos"),
            "secrets": db.query("SELECT * FROM secrets"),
            "emails": db.query("SELECT * FROM emails"),
        }
        out = args.output or "loot_export.json"
        with open(out, "w") as fp:
            json.dump(data, fp, indent=2, default=str)
        console.print(f"[green]💾 Exported ke {out}[/green]")

    elif args.action == "query":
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
        rows = db.query("""
            SELECT target, command, findings_count, scanned_at
            FROM scan_log ORDER BY scanned_at DESC LIMIT 50
        """)
        t = Table(title="📜 Scan Log", box=box.ROUNDED)
        for col in ("Target", "Command", "Findings", "When"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["target"], r["command"],
                      str(r["findings_count"]), r["scanned_at"][:16])
        console.print(t)

    elif args.action == "clear":
        db.conn.execute("DELETE FROM secrets")
        db.conn.execute("DELETE FROM emails")
        db.conn.execute("DELETE FROM repos")
        db.conn.execute("DELETE FROM targets")
        db.conn.execute("DELETE FROM scan_log")
        db.conn.commit()
        console.print("[green]✅ Loot DB dibersihkan.[/green]")

    db.close()


# --- Update main(): tambah subcommand loot & global --db ---
def main():
    p = argparse.ArgumentParser(
        description="🕵️ GH-Recon v2 — GitHub Recon Tool (authorized use only)",
    )
    p.add_argument("--token", help="GitHub token")
    p.add_argument("--db", help="Path ke loot.db (default: loot.db)")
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

    # NEW: loot subcommand
    lt = sub.add_parser("loot", help="Query loot database")
    lt.add_argument("action", choices=[
        "stats", "targets", "repos", "secrets", "emails",
        "export", "query", "log", "clear"
    ])
    lt.add_argument("--target", help="Filter by username")
    lt.add_argument("--sql", help="Raw SQL (untuk action=query)")
    lt.add_argument("--output", help="Output file (untuk action=export)")
    lt.set_defaults(func=cmd_loot)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

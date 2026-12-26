def cmd_loot(args):
    db = init_db(args)
    if not db:
        console.print("[red]db.py tidak ditemukan[/red]")
        return

    raw = getattr(args, "target", None)
    target_filter = parse_target(raw)[0] if raw else None

    if args.action == "stats":
        s = db.stats()
        console.print(Panel.fit(
            "\n".join(f"[bold]{k:12}[/bold] {v}" for k, v in s.items()),
            title="Stats",
        ))

    elif args.action == "web":
        sql = ("SELECT target, scheme, host, status_code, server, "
               "findings_count, scanned_at FROM web_loot")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(target) LIKE ?"
            params = (f"%{target_filter.lower()}%",)
        sql += " ORDER BY scanned_at DESC"
        rows = db.query(sql, params)
        t = Table(title=f"Web Loot ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Scheme", "Host", "Status", "Server", "Findings", "When"):
            t.add_column(col)
        for r in rows:
            t.add_row(
                r["target"], r["scheme"] or "-", r["host"] or "-",
                str(r["status_code"]), r["server"] or "-",
                str(r["findings_count"]), r["scanned_at"][:16],
            )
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
        sql = ("SELECT s.repo, s.file_path, s.secret_type, s.match_snippet, "
               "t.username FROM secrets s JOIN targets t ON t.id = s.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        sql += " ORDER BY s.found_at DESC"
        rows = db.query(sql, params)
        t = Table(title=f"Secrets ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Repo", "File", "Type", "Match"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["repo"], r["file_path"],
                      r["secret_type"], r["match_snippet"])
        console.print(t)

    elif args.action == "emails":
        sql = ("SELECT t.username, e.email, e.source FROM emails e "
               "JOIN targets t ON t.id = e.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        rows = db.query(sql, params)
        t = Table(title=f"Emails ({len(rows)})", box=box.ROUNDED)
        for col in ("Target", "Email", "Source"):
            t.add_column(col)
        for r in rows:
            t.add_row(r["username"], r["email"], r["source"])
        console.print(t)

    elif args.action == "repos":
        sql = ("SELECT t.username, r.name, r.language, r.stars, r.forks "
               "FROM repos r JOIN targets t ON t.id = r.target_id")
        params = ()
        if target_filter:
            sql += " WHERE LOWER(t.username) = LOWER(?)"
            params = (target_filter,)
        sql += " ORDER BY r.stars DESC"
        rows = db.query(sql, params)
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
        for tbl in ("secrets", "emails", "repos", "targets", "scan_log", "web_loot"):
            db.conn.execute(f"DELETE FROM {tbl}")
        db.conn.commit()
        console.print("[green]DB dibersihkan.[/green]")

    db.close()

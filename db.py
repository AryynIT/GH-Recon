#!/usr/bin/env python3
"""
LootDB v9 — SQLite storage untuk GitHub Recon & Web Audit.
"""

import json
import sqlite3
from pathlib import Path

DB_PATH = Path("loot.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    name TEXT,
    email TEXT,
    company TEXT,
    location TEXT,
    blog TEXT,
    twitter TEXT,
    followers INTEGER,
    following INTEGER,
    public_repos INTEGER,
    created_at TEXT,
    scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER REFERENCES targets(id),
    name TEXT,
    full_name TEXT,
    language TEXT,
    stars INTEGER,
    forks INTEGER,
    is_fork INTEGER,
    updated_at TEXT,
    UNIQUE(target_id, name)
);

CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER REFERENCES targets(id),
    repo TEXT,
    file_path TEXT,
    secret_type TEXT,
    match_snippet TEXT,
    url TEXT,
    found_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(repo, file_path, secret_type, match_snippet)
);

CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER REFERENCES targets(id),
    email TEXT,
    source TEXT,
    found_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(target_id, email)
);

CREATE TABLE IF NOT EXISTS scan_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT,
    command TEXT,
    findings_count INTEGER,
    scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS web_loot (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    scheme TEXT,
    host TEXT,
    port INTEGER,
    status_code INTEGER,
    server TEXT,
    powered_by TEXT,
    title TEXT,
    headers_json TEXT,
    exposed_json TEXT,
    forms_count INTEGER,
    inputs_count INTEGER,
    links_count INTEGER,
    scripts_count INTEGER,
    findings_count INTEGER,
    critical_count INTEGER,
    high_count INTEGER,
    medium_count INTEGER,
    low_count INTEGER,
    info_count INTEGER,
    scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS web_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    category TEXT,
    severity TEXT,
    title TEXT,
    detail TEXT,
    evidence TEXT,
    url TEXT,
    found_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS web_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    path TEXT,
    status_code INTEGER,
    size INTEGER,
    content_type TEXT,
    found_at TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(target, path)
);
"""


class LootDB:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # ---------- Targets ----------
    def upsert_target(self, u: dict) -> int:
        cur = self.conn.cursor()
        cur.execute("""
            INSERT INTO targets
                (username, name, email, company, location, blog, twitter,
                 followers, following, public_repos, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(username) DO UPDATE SET
                name=excluded.name,
                email=excluded.email,
                company=excluded.company,
                location=excluded.location,
                blog=excluded.blog,
                twitter=excluded.twitter,
                followers=excluded.followers,
                following=excluded.following,
                public_repos=excluded.public_repos,
                scanned_at=CURRENT_TIMESTAMP
        """, (
            u["login"], u.get("name"), u.get("email"), u.get("company"),
            u.get("location"), u.get("blog"), u.get("twitter_username"),
            u.get("followers"), u.get("following"), u.get("public_repos"),
            u.get("created_at", "")[:10] if u.get("created_at") else None,
        ))
        self.conn.commit()
        cur.execute("SELECT id FROM targets WHERE username=?", (u["login"],))
        return cur.fetchone()["id"]

    def get_target_id(self, username: str):
        row = self.conn.execute(
            "SELECT id FROM targets WHERE LOWER(username)=LOWER(?)",
            (username,),
        ).fetchone()
        return row["id"] if row else None

    # ---------- Repos ----------
    def save_repos(self, target_id: int, repos: list):
        cur = self.conn.cursor()
        for r in repos:
            cur.execute("""
                INSERT INTO repos
                    (target_id, name, full_name, language, stars, forks,
                     is_fork, updated_at)
                VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(target_id, name) DO UPDATE SET
                    language=excluded.language,
                    stars=excluded.stars,
                    forks=excluded.forks,
                    updated_at=excluded.updated_at
            """, (
                target_id, r["name"], r["full_name"], r.get("language"),
                r.get("stargazers_count"), r.get("forks_count"),
                int(r.get("fork", False)),
                r.get("updated_at", "")[:10] if r.get("updated_at") else None,
            ))
        self.conn.commit()

    # ---------- Secrets ----------
    def save_secrets(self, target_id: int, findings: list) -> int:
        cur, added = self.conn.cursor(), 0
        for f in findings:
            try:
                cur.execute("""
                    INSERT INTO secrets
                        (target_id, repo, file_path, secret_type,
                         match_snippet, url)
                    VALUES (?,?,?,?,?,?)
                """, (
                    target_id, f["repo"], f["file"], f["type"],
                    f["match"], f["url"],
                ))
                added += 1
            except sqlite3.IntegrityError:
                pass
        self.conn.commit()
        return added

    # ---------- Emails ----------
    def save_emails(self, target_id: int, emails: list, source="commits") -> int:
        cur, added = self.conn.cursor(), 0
        for e in emails:
            try:
                cur.execute(
                    "INSERT INTO emails (target_id, email, source) VALUES (?,?,?)",
                    (target_id, e, source),
                )
                added += 1
            except sqlite3.IntegrityError:
                pass
        self.conn.commit()
        return added

    # ---------- Web scan ----------
    def save_web_scan(self, data: dict):
        self.conn.execute("""
            INSERT INTO web_loot
                (target, scheme, host, port, status_code, server, powered_by,
                 title, headers_json, exposed_json, forms_count, inputs_count,
                 links_count, scripts_count, findings_count, critical_count,
                 high_count, medium_count, low_count, info_count)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            data.get("target"),
            data.get("scheme"),
            data.get("host"),
            data.get("port"),
            data.get("status_code"),
            data.get("server"),
            data.get("powered_by"),
            data.get("title"),
            json.dumps(data.get("headers", {})),
            json.dumps(data.get("exposed", [])),
            data.get("forms_count", 0),
            data.get("inputs_count", 0),
            data.get("links_count", 0),
            data.get("scripts_count", 0),
            data.get("findings_count", 0),
            data.get("critical_count", 0),
            data.get("high_count", 0),
            data.get("medium_count", 0),
            data.get("low_count", 0),
            data.get("info_count", 0),
        ))
        self.conn.commit()

    def save_web_findings(self, target: str, findings: list) -> int:
        cur, added = self.conn.cursor(), 0
        for f in findings:
            cur.execute("""
                INSERT INTO web_findings
                    (target, category, severity, title, detail, evidence, url)
                VALUES (?,?,?,?,?,?,?)
            """, (
                target, f.get("category"), f.get("severity"),
                f.get("title"), f.get("detail"), f.get("evidence"),
                f.get("url"),
            ))
            added += 1
        self.conn.commit()
        return added

    def save_endpoints(self, target: str, endpoints: list):
        cur = self.conn.cursor()
        for ep in endpoints:
            try:
                cur.execute("""
                    INSERT INTO web_endpoints
                        (target, path, status_code, size, content_type)
                    VALUES (?,?,?,?,?)
                    ON CONFLICT(target, path) DO UPDATE SET
                        status_code=excluded.status_code,
                        size=excluded.size,
                        content_type=excluded.content_type
                """, (
                    target, ep["path"], ep["status_code"],
                    ep["size"], ep["content_type"],
                ))
            except sqlite3.IntegrityError:
                pass
        self.conn.commit()

    # ---------- Log ----------
    def log_scan(self, target: str, command: str, count: int):
        self.conn.execute(
            "INSERT INTO scan_log (target, command, findings_count) VALUES (?,?,?)",
            (target, command, count),
        )
        self.conn.commit()

    # ---------- Query ----------
    def query(self, sql: str, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def stats(self) -> dict:
        c = self.conn
        return {
            "targets": c.execute("SELECT COUNT(*) FROM targets").fetchone()[0],
            "repos": c.execute("SELECT COUNT(*) FROM repos").fetchone()[0],
            "secrets": c.execute("SELECT COUNT(*) FROM secrets").fetchone()[0],
            "emails": c.execute("SELECT COUNT(*) FROM emails").fetchone()[0],
            "web_loot": c.execute("SELECT COUNT(*) FROM web_loot").fetchone()[0],
            "web_findings": c.execute("SELECT COUNT(*) FROM web_findings").fetchone()[0],
            "web_endpoints": c.execute("SELECT COUNT(*) FROM web_endpoints").fetchone()[0],
            "scans": c.execute("SELECT COUNT(*) FROM scan_log").fetchone()[0],
        }

    def close(self):
        self.conn.close()

#!/usr/bin/env bash
# Builds a small repo: one clean commit, then an uncommitted "pull request" that adds real vulnerabilities.
set -euo pipefail
D="${1:-/tmp/demo-repo}"
rm -rf "$D" && mkdir -p "$D/app" && cd "$D"
git init -q && git config user.email demo@example.com && git config user.name demo

cat > app/users.py << 'PY'
import sqlite3


def get_user(conn, name):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()
PY
git add . && git commit -qm "Initial clean version"

cat > app/users.py << 'PY'
import os
import sqlite3
import yaml

API_TOKEN = "x9Kq2LmZp8Rt4VwB7nYc1Hs6"


def get_user(conn, name):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()


def find_by_email(conn, email):
    query = f"SELECT * FROM users WHERE email = '{email}'"
    return conn.execute(query).fetchall()


def backup(dest):
    os.system("tar czf " + dest + " data/")


def read_config(text):
    return yaml.load(text)
PY
echo "demo repo ready at $D (changes are uncommitted, like a PR before merge)"

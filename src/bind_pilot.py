"""Bind the first Casdoor-generated subject once, before starting the pilot Hub."""
import os
import sqlite3
from pathlib import Path

with sqlite3.connect("file:/opt/bsl/casdoor/data/casdoor.db?mode=ro",uri=True) as db:
    row = db.execute("SELECT id FROM user WHERE owner='bsl' AND name='pilot' AND is_admin=0 AND is_forbidden=0 AND is_deleted=0").fetchone()
if not row or not row[0]:
    raise SystemExit("pilot has not been provisioned")
target = Path("private/pilot-owner")
if target.exists():
    if target.read_text().strip() != row[0]:
        raise SystemExit("pilot subject changed; review ownership before granting access")
else:
    with target.open("x") as out:
        out.write(row[0] + "\n")
    os.chmod(target, 0o444)

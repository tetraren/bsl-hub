"""One-time relocation on aitest, with stopped services, backup and verified rollback."""
import hashlib
import os
import shutil
import sqlite3
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

source = Path("/srv/bsl")
dest = Path("/opt/bsl")
configs = ("compose.yaml", "prepare.py", "bind_pilot.py", "publish_nginx.py")
def compose(root, *args):
    subprocess.run(["docker", "compose", *args], cwd=root/"prototype", check=True)

def check(root):
    wait_until = time.monotonic() + 120
    while time.monotonic() < wait_until:
        try:
            urllib.request.urlopen("http://127.0.0.1:18550/healthz", timeout=2).close()
            subprocess.run(["python3","probe_bsl.py"],cwd=root/"prototype",timeout=12,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,check=True)
            break
        except (OSError,subprocess.SubprocessError):
            time.sleep(2)
    else:
        raise RuntimeError("services did not become ready")
    subprocess.run(["python3","check_oauth.py","--server-loopback"],cwd=root/"prototype",timeout=100,check=True)

def fingerprint(folder):
    h=hashlib.sha256()
    for item in sorted(folder.rglob("*")):
        if item.is_file():
            h.update(str(item.relative_to(folder)).encode()+b"\0")
            with item.open("rb") as f:
                h.update(hashlib.file_digest(f,"sha256").digest())
    return h.digest()

if source.resolve(strict=True)!=source or not (source/"prototype/.bsl-prototype").is_file():
    raise SystemExit("unexpected source")
if dest.exists() or dest.is_symlink() or dest.parent.resolve()!=Path("/opt"):
    raise SystemExit("destination already in use")
if source.stat().st_dev!=dest.parent.stat().st_dev:
    raise SystemExit("migration requires same filesystem")
if subprocess.check_output(["hostname","-s"],text=True).strip()!="aitest":
    raise SystemExit("unexpected host")
original={f:(source/"prototype"/f).read_bytes() for f in configs}
if any(b"/srv/bsl" not in data for data in original.values()):
    raise SystemExit("configuration differs from the staged migration")
backup=source/"backups"/datetime.now(timezone.utc).strftime("relocation-%Y%m%dT%H%M%SZ")
backup.mkdir(mode=0o700)
for filename in configs:
    shutil.copy2(source/"prototype"/filename,backup/filename)
try:
    compose(source,"stop","hub","casdoor","bsl")
    dbpath=source/"casdoor/data/casdoor.db"
    with sqlite3.connect(f"file:{dbpath}?mode=ro",uri=True) as live, sqlite3.connect(backup/"casdoor.db") as copy:
        live.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone()!=("ok",):
            raise RuntimeError("SQLite backup integrity check failed")
    os.chmod(backup/"casdoor.db",0o600)
    trees=["casdoor/data","workspaces","prototype/private"]
    fingerprints=[fingerprint(source/tree) for tree in trees]
    source.rename(dest)
    for f,data in original.items():
        (dest/"prototype"/f).write_bytes(data.replace(b"/srv/bsl",b"/opt/bsl"))
    if [fingerprint(dest/tree) for tree in trees]!=fingerprints:
        raise RuntimeError("data changed during relocation")
    compose(dest,"config","-q")
    compose(dest,"up","-d","--no-build","--force-recreate")
    check(dest)
except BaseException:
    if dest.exists():
        compose(dest,"stop")
        dest.rename(source)
    for f,data in original.items():
        (source/"prototype"/f).write_bytes(data)
    compose(source,"up","-d","--no-build","--force-recreate")
    check(source)
    raise
print("Relocation complete, verified SQLite backup at", dest/backup.relative_to(source)/"casdoor.db")

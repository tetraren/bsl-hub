"""Move the existing Casdoor instance to an independent project on aitest."""

from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import time

import requests

BSL = Path("/opt/bsl/prototype")
OLD = Path("/opt/bsl/casdoor")
NEW = Path("/opt/casador")
NETWORK = "casdoor-auth"
PRIVATE_FILES = ("app.conf", "init_data.json", "admin-password", "pilot-password", "app-id", "app-secret")
CASDOOR = "http://127.0.0.1:18551/bsl/auth"
STAGING = Path(__file__).resolve().parent


def compose(project_dir, *args):
    return subprocess.check_output(["docker", "compose", *args], cwd=project_dir, text=True, timeout=85)


def public_keys(session):
    result = session.get(CASDOOR + "/.well-known/jwks", timeout=4)
    result.raise_for_status()
    keys = result.json()["keys"]
    if not keys:
        raise RuntimeError("empty Casdoor signing key set")
    return hashlib.sha256(json.dumps(keys, sort_keys=True).encode()).digest()


def wait_for_keys(session, expected):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            actual = public_keys(session)
        except requests.RequestException:
            time.sleep(0.5)
            continue
        if actual != expected:
            raise RuntimeError("Casdoor returned a different signing key set")
        return
    raise RuntimeError("Casdoor did not become ready")


def sqlite_backup(target):
    with sqlite3.connect(f"file:{OLD}/data/casdoor.db?mode=ro", uri=True) as db, sqlite3.connect(target) as copy:
        db.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Casdoor backup integrity check failed")
    target.chmod(0o600)


def replace_config(data):
    path = BSL / "compose.yaml"
    pending = path.with_name("compose.yaml.next")
    pending.write_bytes(data)
    os.replace(pending, path)


def check_bsl(checker, password):
    subprocess.run(["python3", str(checker), "--server-loopback", "--expect-version", "0.1.0",
                    "--password-file", str(password)], cwd=BSL, timeout=90, check=True)


def main():
    if os.getuid() != 0 or subprocess.check_output(["hostname", "-s"], text=True).strip() != "aitest":
        raise RuntimeError("expected the authorised aitest host")
    if NEW.exists() or NEW.is_symlink() or OLD.resolve(strict=True) != OLD:
        raise RuntimeError("unexpected Casdoor source or destination")
    if OLD.stat().st_dev != NEW.parent.stat().st_dev:
        raise RuntimeError("source and destination must be on the same filesystem")
    for name in PRIVATE_FILES:
        path = BSL / "private" / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("existing Casdoor configuration is incomplete")
    current = compose(BSL, "ps", "-q", "casdoor").strip()
    if not current:
        raise RuntimeError("active BSL-owned Casdoor is missing")
    config = json.loads(compose(BSL, "config", "--format", "json"))
    if config["name"] != "bsl-sync" or set(config["services"]) != {"bsl", "casdoor", "hub"}:
        raise RuntimeError("unexpected active service layout")
    if (OLD / "private").exists() or (OLD / "compose.yaml").exists():
        raise RuntimeError("unexpected files at the Casdoor source")
    checker = STAGING.parent / "check_oauth.py"
    if not checker.is_file():
        raise RuntimeError("missing OAuth validation")
    config["services"].pop("casdoor")
    config["services"]["hub"].get("depends_on", {}).pop("casdoor", None)
    config["networks"]["auth"] = {"name": NETWORK, "external": True}
    pending = (json.dumps(config, indent=2) + "\n").encode()
    old_config = (BSL / "compose.yaml").read_bytes()

    snapshot = Path("/opt/bsl/backups") / datetime.now(timezone.utc).strftime("casador-%Y%m%dT%H%M%S%fZ")
    snapshot.mkdir(mode=0o700)
    (snapshot / "bsl-compose.yaml").write_bytes(old_config)
    with requests.Session() as session:
        session.trust_env = False
        expected_keys = public_keys(session)
        sqlite_backup(snapshot / "casdoor.db")
        networks = subprocess.check_output(["docker", "network", "ls", "--format", "{{.Name}}"], text=True).splitlines()
        if NETWORK in networks:
            raise RuntimeError("the standalone network name is already in use")
        subprocess.run(["docker", "network", "create", NETWORK], check=True, stdout=subprocess.DEVNULL)
        retired = False
        moved = []
        try:
            compose(BSL, "stop", "casdoor")
            OLD.rename(NEW)
            (NEW / "private").mkdir(mode=0o700)
            for name in PRIVATE_FILES:
                (BSL / "private" / name).rename(NEW / "private" / name)
                moved.append(name)
            shutil.copy2(STAGING / "compose.yaml", NEW / "compose.yaml")
            compose(NEW, "config", "-q")
            compose(NEW, "up", "-d", "--no-build", "casdoor")
            wait_for_keys(session, expected_keys)
            replace_config(pending)
            compose(BSL, "up", "-d", "--no-deps", "--no-build", "hub")
            check_bsl(checker, NEW / "private" / "pilot-password")
            retired = True
        except BaseException:
            replace_config(old_config)
            if NEW.is_dir() and (NEW / "compose.yaml").is_file():
                compose(NEW, "down")
                (NEW / "compose.yaml").rename(snapshot / "casador-compose.failed.yaml")
            for name in moved:
                (NEW / "private" / name).rename(BSL / "private" / name)
            if NEW.is_dir():
                if (NEW / "private").exists():
                    (NEW / "private").rmdir()
                NEW.rename(OLD)
            compose(BSL, "up", "-d", "--no-build", "casdoor")
            wait_for_keys(session, expected_keys)
            compose(BSL, "up", "-d", "--no-deps", "--no-build", "hub")
            check_bsl(checker, BSL / "private" / "pilot-password")
            raise
        if retired:
            subprocess.run(["docker", "rm", current], check=True, stdout=subprocess.DEVNULL)
        shutil.copy2(checker, BSL / "check_oauth.py")
    print(f"Casdoor deployed at {NEW}. Original keys preserved. SQLite and Compose backup: {snapshot}", flush=True)


if __name__ == "__main__":
    main()

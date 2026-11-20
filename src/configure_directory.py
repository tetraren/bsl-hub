"""Install the Casdoor directory application and its private lifecycle webhook on aitest."""

import argparse
import datetime
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import uuid

import requests

ROOT = Path("/opt/bsl/prototype")
PRIVATE = ROOT / "private"
CASDOOR_PRIVATE = Path("/opt/casador/private")
CASDOOR = "http://127.0.0.1:18551/bsl/auth/api/"
APP = "bsl-hub-directory"
WEBHOOK = "bsl-hub-lifecycle"
UID = 65532
DB = Path("/opt/casador/data/casdoor.db")
WORKSPACES = Path("/opt/bsl/workspaces")


def api(session, method, path, *, api_url=CASDOOR, expected="ok", **kwargs):
    response = session.request(method, api_url + path, timeout=12, allow_redirects=False, **kwargs)
    if response.status_code != 200:
        raise RuntimeError(f"Casdoor {path.split('?')[0]} HTTP {response.status_code}")
    result = response.json()
    if result.get("status") != expected:
        raise RuntimeError(f"Casdoor {path.split('?')[0]} rejected the operation")
    return result


def admin_session(api_url=CASDOOR, private=CASDOOR_PRIVATE):
    session = requests.Session()
    session.trust_env = False
    api(session, "POST", "login", api_url=api_url, json={
        "application": "app-built-in", "organization": "built-in", "username": "admin",
        "password": (private / "admin-password").read_text().strip(),
        "type": "login", "signinMethod": "Password",
    })
    account = api(session, "GET", "get-account", api_url=api_url)["data"]
    if not account or (account["owner"], account["name"], account["isAdmin"]) != ("built-in", "admin", True):
        raise RuntimeError("expected the existing local Casdoor administrator")
    return session


def backup():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    directory = ROOT.parent / "backups" / ("multiuser-" + stamp)
    directory.mkdir(mode=0o700)
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as source, sqlite3.connect(directory / "casdoor.db") as copy:
        source.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Casdoor backup failed validation")
    (directory / "casdoor.db").chmod(0o600)
    print(f"Casdoor SQLite backup verified at {directory}", flush=True)
    return directory


def configure_application(admin, api_url=CASDOOR, private=PRIVATE):
    credentials = private / "directory.json"
    previous = api(admin, "GET", "get-application", api_url=api_url,
                   params={"id": f"admin/{APP}", "organization": "bsl"})["data"]
    if not credentials.exists():
        if previous:
            raise RuntimeError("existing directory application cannot be adopted without its local credential")
        secret = {"clientId": secrets.token_hex(16), "clientSecret": secrets.token_urlsafe(32),
                  "webhookSecret": secrets.token_urlsafe(32)}
        with open(credentials, "x", opener=lambda path, flags: os.open(path, flags, 0o400)) as out:
            json.dump(secret, out)
        os.chown(credentials, UID, UID)
    secret = json.loads(credentials.read_bytes())
    if previous is None:
        api(admin, "POST", "add-application", api_url=api_url, json={
            "owner": "admin", "name": APP, "displayName": "BSL Hub directory", "organization": "bsl",
            "clientId": secret["clientId"], "clientSecret": secret["clientSecret"], "cert": "cert-built-in",
            "enablePassword": False, "enableSignUp": False, "disableSignin": True,
        })
    elif previous["organization"] != "bsl" or previous["clientId"] != secret["clientId"]:
        raise RuntimeError("directory application identity differs from configured credentials")
    with requests.Session() as runtime:
        runtime.trust_env = False
        runtime.auth = secret["clientId"], secret["clientSecret"]
        roster = api(runtime, "GET", "get-users", api_url=api_url, params={"owner": "bsl", "pageSize": 32, "p": 1})
        users = roster["data"]
        if not isinstance(users, list) or not users or any(user["owner"] != "bsl" for user in users):
            raise RuntimeError("directory credential returned an invalid roster")
        rejected = runtime.get(api_url + "get-users", params={"owner": "built-in"}, timeout=12, allow_redirects=False)
        if rejected.status_code == 200 and rejected.json().get("status") == "ok":
            raise RuntimeError("directory credential has access outside the bsl organization")
    print(f"Scoped Casdoor directory responds, pagination field {type(roster.get('data2')).__name__}", flush=True)
    return secret


def set_webhook(admin, secret, target, api_url=CASDOOR):
    endpoint = f"http://bsl-{target}-hub-1:8080/internal/casdoor/webhook" if target != "off" else ""
    params = {"id": f"admin/{WEBHOOK}", "organization": "built-in"}
    old = api(admin, "GET", "get-webhook", params=params, api_url=api_url)["data"]
    if not old and not endpoint:
        return
    data = {
        "owner": "admin", "name": WEBHOOK, "organization": "built-in",
        "createdTime": (old or {}).get("createdTime") or datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "url": endpoint or old["url"], "method": "POST", "contentType": "application/json",
        "headers": [{"name": "Authorization", "value": "Bearer " + secret["webhookSecret"]}],
        "events": ["add-user", "update-user", "delete-user", "forbid-user", "unforbid-user"],
        "objectFields": ["owner", "name", "id"], "singleOrgOnly": False, "isEnabled": bool(endpoint),
        "maxRetries": 2, "retryInterval": 15,
    }
    api(admin, "POST", "update-webhook" if old else "add-webhook", params=params if old else None, json=data, api_url=api_url)
    print(f"Casdoor lifecycle webhook target: {target}", flush=True)


def bind_pilot(admin):
    owner = (PRIVATE / "pilot-owner").read_text().strip()
    pilot = api(admin, "GET", "get-user", params={"id": "bsl/pilot"})["data"]
    if not pilot or owner != pilot["id"] or str(uuid.UUID(owner)) != owner:
        raise RuntimeError("the pilot identity does not match the existing binding")
    current = WORKSPACES / "pilot" / "demo"
    assigned = WORKSPACES / owner / "demo"
    if WORKSPACES.resolve(strict=True) != WORKSPACES or current.resolve(strict=True) != current:
        raise RuntimeError("unexpected original workspace path")
    if sorted(p.name for p in current.iterdir()) != ["Module.bsl"] or (current / "Module.bsl").is_symlink():
        raise RuntimeError("the pilot workspace is no longer the original single-file demo")
    for path in (assigned.parent, assigned):
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            raise RuntimeError("invalid destination for pilot")
        path.mkdir(mode=0o750, exist_ok=True)
        path.chmod(0o750)
    os.chown(assigned.parent, UID, UID)
    os.chown(assigned, 0, UID)
    artifact = assigned / "Module.bsl"
    if not artifact.exists() and not artifact.is_symlink():
        shutil.copyfile(current / "Module.bsl", artifact)
        os.chown(artifact, 0, UID)
        artifact.chmod(0o640)
    if artifact.is_symlink() or artifact.read_bytes() != (current / "Module.bsl").read_bytes():
        raise RuntimeError("the new pilot file differs from the original")
    os.chown(WORKSPACES, 0, UID)
    WORKSPACES.chmod(0o770)
    print("Pilot demo bound to its existing stable owner and verified byte for byte", flush=True)


def main():
    command = argparse.ArgumentParser()
    command.add_argument("action", choices=("prepare", "stage", "sync", "off"))
    args = command.parse_args()
    if Path.cwd() != ROOT or not (ROOT / ".bsl-prototype").is_file() or os.getuid() != 0:
        raise SystemExit("run as root in the existing aitest BSL prototype")
    with admin_session() as admin:
        if args.action == "prepare":
            backup()
            configure_application(admin)
            bind_pilot(admin)
        else:
            secret = json.loads((PRIVATE / "directory.json").read_bytes())
            set_webhook(admin, secret, args.action)


if __name__ == "__main__":
    main()

"""Upgrade BSL Sync Hub from 0.3.1 to 0.3.2 on aitest."""

import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

from publish_sync import (ISSUER, ORIGIN, OVERRIDE, RESOURCE, ROOT, STATE, SYNC_NGINX,
                          call, expect, replace, verify_sync, wait_http)


OLD_IMAGE = "bsl-sync-hub:0.3.1"
IMAGE = "bsl-sync-hub:0.3.2"
COMPOSE = ("docker", "compose", "-p", "bsl-sync", "-f", "compose.yaml", "-f", OVERRIDE.name)


def image_running():
    return subprocess.check_output(
        ["docker", "inspect", "-f", "{{.Config.Image}}", "bsl-sync-hub-1"], text=True).strip()


def verify_removal(session, access):
    api = RESOURCE + "/v1"
    project = "release-check-032-" + secrets.token_hex(6)
    headers = {"Authorization": "Bearer " + access}

    def request(method, endpoint, status, **kwargs):
        return expect(session.request(method, api + endpoint, headers=headers, timeout=35,
                                      allow_redirects=False, **kwargs), status, f"{method} {endpoint}")

    lookup = {"project": project}
    initial = request("POST", "/projects", 201, json=lookup).json()
    pilot = (ROOT / "private/pilot-owner").read_text().strip()
    if initial["project"] != project or initial["owner"] != pilot or initial["revision"] != 0:
        raise RuntimeError("expected a newly created disposable project owned by pilot")
    try:
        content = "Процедура ПроверкаУдаления() Экспорт\nКонецПроцедуры\n".encode()
        module = "Module.bsl"
        plan = request("POST", "/plan", 200, json={"project": project, "baseRevision": 0, "changes": [{
            "path": module, "action": "add", "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
        }]}).json()
        request("PUT", "/files", 204, params={**lookup, "planId": plan["planId"], "path": module}, data=content)
        request("POST", "/commit", 200, json={**lookup, "planId": plan["planId"]})
        for _ in range(20):
            indexed = request("GET", "/status", 200, params=lookup).json()
            if indexed["revision"] == indexed["indexedRevision"] == 1 and indexed["indexState"] == "ready":
                break
            time.sleep(1)
        else:
            raise RuntimeError("disposable project was not indexed")
        request("DELETE", "/projects", 409, params={**lookup, "owner": pilot, "version": initial["version"]})
        target = {**lookup, "owner": pilot, "version": indexed["version"]}
        request("DELETE", "/projects", 204, params=target)
        request("DELETE", "/projects", 204, params=target)
        request("GET", "/status", 404, params=lookup)
        for path in (ROOT.parent / "workspaces" / pilot / project, STATE / pilot / project):
            if path.exists() or path.is_symlink():
                raise RuntimeError("disposable project data remains after DELETE")
    except Exception:
        current = session.get(api + "/status", params=lookup, headers=headers, timeout=8)
        if current.status_code == 200 and current.json().get("owner") == pilot:
            retry = session.delete(api + "/projects", params={**lookup, "owner": pilot,
                "version": current.json()["version"]}, headers=headers, timeout=35)
            print(f"Disposable project cleanup: HTTP {retry.status_code}", flush=True)
        raise
    print(f"PASS {project}: indexed, stale DELETE 409, DELETE 204 twice and status 404", flush=True)


def main(package):
    if os.geteuid() != 0 or socket.gethostname() != "aitest" or image_running() != OLD_IMAGE:
        raise RuntimeError("expected the aitest Hub 0.3.1 deployment")
    old_compose = OVERRIDE.read_bytes()
    if old_compose.count(OLD_IMAGE.encode()) != 1:
        raise RuntimeError("expected a single Hub tag in the installed Compose override")
    old_nginx = SYNC_NGINX.read_bytes()
    before = b"limit_except GET POST PUT { deny all; }"
    after = b"limit_except GET POST PUT DELETE { deny all; }"
    if old_nginx.count(before) != 1:
        raise RuntimeError("expected an unmodified Sync method rule")
    new_nginx = old_nginx.replace(before, after)
    if new_nginx.splitlines() != (package / "bsl-sync-locations.conf").read_bytes().splitlines():
        raise RuntimeError("the installed Sync snippet differs from the release in other settings")

    for name in ("hub", "hub.test"):
        (package / name).chmod(0o555)
    call("nginx", "-t")
    call("docker", "build", "--network=none", "-t", IMAGE, str(package), timeout=120)
    call("docker", "run", "--rm", "--network=none", "--read-only", "--tmpfs", "/tmp:size=64m",
         "--mount", f"type=bind,src={package / 'hub.test'},dst=/hub.test,readonly",
         "--entrypoint", "/hub.test", IMAGE, "-test.v")

    resolve = socket.getaddrinfo

    def local_route(host, *args, **kwargs):
        return resolve("127.0.0.1" if host == urlsplit(ORIGIN).hostname else host, *args, **kwargs)

    socket.getaddrinfo = local_route
    session = requests.Session()
    session.trust_env = False
    client = expect(session.get(RESOURCE, timeout=8), 200, "existing Sync discovery").json()["client_id"]
    issuer = expect(session.get(ISSUER + "/.well-known/openid-configuration", timeout=8), 200,
                    "existing Casdoor discovery").json()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = ROOT.parent / "backups" / ("sync-0.3.2-" + stamp)
    backup.mkdir(mode=0o700)
    for path in (OVERRIDE, SYNC_NGINX):
        shutil.copy2(path, backup / path.name)
    print(f"Rollback files: {backup}", flush=True)
    source = ROOT / "hub"
    candidate = backup / "candidate-hub"
    shutil.copytree(package / "hub-src", candidate)

    try:
        source.rename(backup / "hub")
        candidate.rename(source)
        replace(OVERRIDE, old_compose.replace(OLD_IMAGE.encode(), IMAGE.encode()))
        replace(SYNC_NGINX, new_nginx)
        call(*COMPOSE, "config", "-q")
        call("nginx", "-t")
        call(*COMPOSE, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "hub")
        if image_running() != IMAGE:
            raise RuntimeError("Compose did not activate Hub 0.3.2")
        readiness = wait_http(session, "http://127.0.0.1:18550/sync", "Hub 0.3.2 discovery")
        if readiness.json()["client_id"] != client:
            raise RuntimeError("the public Sync client changed")
        call("systemctl", "reload", "nginx")
        session.close()
        for _ in range(12):
            probe = session.delete(RESOURCE + "/v1/projects", timeout=3,
                                   headers={"Connection": "close"}, allow_redirects=False)
            if probe.status_code == 401 and "resource_metadata=" in probe.headers.get("WWW-Authenticate", ""):
                break
            time.sleep(1)
        else:
            raise RuntimeError("public DELETE did not reach the Hub authentication guard")
        access = verify_sync(session, issuer, client)
        verify_removal(session, access)
        for path in ("/bsl/mcp", "/mcp"):
            expect(session.get(ORIGIN + path, timeout=8), 401, path)
    except Exception:
        replace(OVERRIDE, old_compose)
        replace(SYNC_NGINX, old_nginx)
        if (backup / "hub").is_dir():
            if source.exists():
                source.rename(backup / "failed-hub")
            (backup / "hub").rename(source)
        call("nginx", "-t")
        call("systemctl", "reload", "nginx")
        call(*COMPOSE, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "hub")
        raise
    print(f"Published Hub 0.3.2 and DELETE for {RESOURCE}/v1/projects", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

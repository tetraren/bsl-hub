"""Promote the verified Hub/BSL candidate on aitest after production authorization."""

import argparse
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time

import requests

from configure_directory import (
    APP, ROOT, WEBHOOK, WORKSPACES, admin_session, api, backup, bind_pilot, configure_application, set_webhook,
)

CANDIDATE = "bsl-shared-auth:0.2.0"
RELEASE = "bsl-sync-hub:0.2.0"
CASADOR = Path("/opt/casador")
SOURCE_FILES = ("main.go", "auth.go", "projects.go", "analyzer.go", "directory.go", "tools.go", "proxy.go",
                "go.mod", "go.sum", "Dockerfile")


def command(*args, timeout=90):
    return subprocess.check_output(args, cwd=ROOT, timeout=timeout, text=True)


def compose(*args, timeout=90):
    return command("docker", "compose", "-p", "bsl-sync", *args, timeout=timeout)


def serve():
    compose("config", "-q")
    compose("up", "-d", "--no-deps", "--no-build", "bsl", "hub")


def analyzer_ready(session, address):
    url = f"http://{address}:8080/mcp"
    headers = {"Accept": "application/json, text/event-stream"}
    message = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "bsl-deployment-check", "version": "1"},
    }}
    with session.post(url, json=message, headers=headers, stream=True, timeout=3) as response:
        if response.status_code != 200:
            return False
        session_id = response.headers.get("Mcp-Session-Id")
        if "text/event-stream" in response.headers.get("Content-Type", ""):
            result = next((json.loads(line[5:]) for line in response.iter_lines(chunk_size=1)
                           if line.startswith(b"data:")), {})
        else:
            result = response.json()
    if session_id:
        headers.update({"Mcp-Session-Id": session_id, "MCP-Protocol-Version": "2025-11-25"})
        try:
            session.delete(url, headers=headers, timeout=2).close()
        except requests.RequestException:
            pass
    return result.get("result", {}).get("serverInfo", {}).get("name") == "BSL Language Server"


def wait_ready():
    container = compose("ps", "-q", "bsl").strip()
    networks = json.loads(command("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", container))
    address = ip_address(networks["bsl-sync_analysis"]["IPAddress"])
    if address.version != 4 or not address.is_private:
        raise RuntimeError("expected the BSL LS address on its private Compose network")
    deadline = time.monotonic() + 55
    with requests.Session() as session:
        session.trust_env = False
        while time.monotonic() < deadline:
            try:
                if session.get("http://127.0.0.1:18551/bsl/auth/api/health", timeout=2).ok and session.get(
                    "http://127.0.0.1:18550/healthz", timeout=2
                ).ok and analyzer_ready(session, address):
                    return
            except (requests.RequestException, ValueError):
                pass
            time.sleep(0.5)
    raise RuntimeError("Casdoor, Hub and BSL LS did not become ready")


def owned_disabled_hook(hook):
    credential = ROOT / "private/directory.json"
    if not credential.is_file() or hook.get("isEnabled", True):
        return False
    secret = json.loads(credential.read_bytes())["webhookSecret"]
    return (
        hook.get("owner") == "admin"
        and hook.get("name") == WEBHOOK
        and hook.get("organization") == "built-in"
        and hook.get("url") == "http://bsl-sync-hub-1:8080/internal/casdoor/webhook"
        and hook.get("headers") == [{"name": "Authorization", "value": "Bearer " + secret}]
    )


def replace_file(src, dst):
    temp = dst.with_name(dst.name + ".multiuser-new")
    shutil.copy2(src, temp)
    os.replace(temp, dst)


def main(source, image):
    if (
        Path.cwd() != ROOT or os.getuid() != 0 or command("hostname", "-s").strip() != "aitest"
        or not (ROOT / ".bsl-prototype").is_file()
    ):
        raise SystemExit("run only inside the existing aitest deployment")
    if not re.fullmatch(r"/opt/bsl/multiuser-test\.[a-zA-Z0-9]+", str(source)) or source.resolve(strict=True) != source:
        raise SystemExit("expected an isolated acceptance directory")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image) or (
        command("docker", "image", "inspect", CANDIDATE, "--format", "{{.Id}}").strip() != image
    ):
        raise SystemExit("candidate image differs from the approved build")
    proof = (source / "verify.log").read_text()
    if "MULTIUSER ACCEPTANCE PASSED" not in proof or image not in proof.splitlines():
        raise SystemExit("isolated integration tests have not passed")
    for name in SOURCE_FILES:
        file = source / "hub" / name
        if not file.is_file() or file.is_symlink():
            raise SystemExit("candidate source is incomplete")

    old_compose = ROOT / "compose.yaml"
    active = json.loads(compose("config", "--format", "json"))
    if (set(active["services"]) != {"bsl", "hub"} or active["networks"]["auth"].get("name") != "casdoor-auth"
            or not any(mount.get("target") == "/etc/hub/pilot-sub" for mount in active["services"]["hub"]["volumes"])):
        raise SystemExit("active deployment has changed; review it before promotion")
    with admin_session() as admin:
        if api(admin, "GET", "get-application", params={"id": f"admin/{APP}", "organization": "bsl"})["data"]:
            raise SystemExit("directory application already exists; review it before promotion")
        hook = api(admin, "GET", "get-webhook", params={"id": f"admin/{WEBHOOK}", "organization": "built-in"})["data"]
        if hook and not owned_disabled_hook(hook):
            raise SystemExit("existing lifecycle webhook differs from this installer's disabled webhook")
        snapshot = backup()
        shutil.copy2(old_compose, snapshot / "compose.yaml")
        next_hub = snapshot / "new-hub"
        next_hub.mkdir()
        for name in SOURCE_FILES:
            shutil.copy2(source / "hub" / name, next_hub / name)
        shutil.copy2(ROOT / "check_oauth.py", snapshot / "check_oauth.py")
        workspace_stat = WORKSPACES.stat()
        secret = None
        try:
            secret = configure_application(admin)
            bind_pilot(admin)
            set_webhook(admin, secret, "sync")
            command("docker", "image", "tag", image, RELEASE)
            replace_file(source / "compose.yaml", old_compose)
            serve()
            with sqlite3.connect(snapshot / "casdoor.db") as db:
                first_webhook = db.execute("SELECT count(*) FROM webhook").fetchone()[0] == 0
            if first_webhook:
                # Casdoor v4.29 only starts its delivery worker if a webhook exists at boot.
                subprocess.run(["docker", "compose", "restart", "casdoor"], cwd=CASADOR, check=True, timeout=60)
            wait_ready()
            print("BSL LS accepted MCP initialization on its private network", flush=True)
            subprocess.run(["python3", str(source / "check_oauth.py"), "--server-loopback",
                            "--expect-version", "0.2.0"], cwd=ROOT, timeout=90, check=True)
            (ROOT / "hub").rename(snapshot / "hub")
            next_hub.rename(ROOT / "hub")
            replace_file(source / "check_oauth.py", ROOT / "check_oauth.py")
        except BaseException:
            try:
                logs = compose("logs", "--no-color", "--tail", "100", "bsl", "hub")
                (snapshot / "failed-bsl-startup.log").write_text(logs, encoding="utf-8")
            except (OSError, subprocess.SubprocessError):
                pass
            replace_file(snapshot / "compose.yaml", old_compose)
            if (snapshot / "hub").is_dir():
                if (ROOT / "hub").exists():
                    (ROOT / "hub").rename(snapshot / "hub-failed")
                (snapshot / "hub").rename(ROOT / "hub")
            replace_file(snapshot / "check_oauth.py", ROOT / "check_oauth.py")
            os.chown(WORKSPACES, workspace_stat.st_uid, workspace_stat.st_gid)
            WORKSPACES.chmod(workspace_stat.st_mode & 0o7777)
            serve()
            wait_ready()
            if secret:
                with admin_session() as recovery:
                    set_webhook(recovery, secret, "off")
                    app = api(recovery, "GET", "get-application",
                              params={"id": f"admin/{APP}", "organization": "bsl"})["data"]
                    if app and app.get("clientId") == secret["clientId"]:
                        api(recovery, "POST", "delete-application",
                            json={"owner": "admin", "name": APP, "organization": "bsl"})
            raise
    print(f"Hub 0.2.0 passed HTTPS OAuth verification. Rollback files: {snapshot}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("image")
    options = parser.parse_args()
    main(options.source, options.image)

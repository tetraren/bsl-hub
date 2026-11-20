"""First deployment of BSL Sync Hub 0.3.1 on aitest."""

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests


ORIGIN = "https://myvpn.mytunnel.org"
AUTH = ORIGIN + "/bsl/auth"
RESOURCE = ORIGIN + "/sync"
ISSUER = AUTH + "/orgs/bsl"
STATE = Path("/opt/bsl/hub/data/sync")
ROOT = Path("/opt/bsl/prototype")
OVERRIDE = ROOT / "compose.override.yaml"
IMAGE = "bsl-sync-hub:0.3.1"
BSL_NGINX = Path("/etc/nginx/snippets/bsl-locations.conf")
SYNC_NGINX = Path("/etc/nginx/snippets/bsl-sync-locations.conf")
LIMITS_NGINX = Path("/etc/nginx/conf.d/bsl-limits.conf")
INCLUDE = f"include {SYNC_NGINX};"


def call(*args, timeout=60):
    subprocess.run(args, check=True, cwd=ROOT, timeout=timeout)


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
    try:
        tmp.write_bytes(data)
        tmp.chmod((path.stat().st_mode & 0o777) if path.exists() else 0o644)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def expect(response, status, label):
    if response.status_code != status:
        raise RuntimeError(f"{label}: HTTP {response.status_code}, expected {status}")
    return response


def wait_http(session, url, label):
    last = "no response"
    for _ in range(20):
        try:
            response = session.get(url, headers={"Connection": "close"}, timeout=2, allow_redirects=False)
            if response.status_code == 200:
                print(f"PASS {label}", flush=True)
                return response
            last = f"HTTP {response.status_code}"
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError(f"{label}: {last}")


def provider_url(value):
    if not value.startswith(AUTH + "/"):
        raise RuntimeError("unexpected OAuth endpoint")
    return value


def verify_sync(session, discovery, client_id):
    metadata = expect(session.get(RESOURCE, timeout=8), 200, "Sync discovery").json()
    well_known = ORIGIN + "/.well-known/oauth-protected-resource/sync"
    if metadata != expect(session.get(well_known, timeout=8), 200, "Sync resource metadata").json():
        raise RuntimeError("Sync discovery documents differ")
    if (metadata.get("resource") != RESOURCE or metadata.get("client_id") != client_id
            or metadata.get("authorization_servers") != [ISSUER] or metadata.get("scopes_supported") != ["sync:write"]):
        raise RuntimeError("unexpected Sync metadata")

    status_url = RESOURCE + "/v1/status?project=sync-check-" + secrets.token_hex(6)
    check = expect(session.get(status_url, timeout=8), 401, "anonymous Sync access")
    if well_known not in check.headers.get("WWW-Authenticate", ""):
        raise RuntimeError("Sync 401 lacks its metadata URL")

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        callback = f"http://127.0.0.1:{listener.getsockname()[1]}/callback"
    verifier = secrets.token_urlsafe(48)
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    authorize = provider_url(discovery["authorization_endpoint"])
    browser = session.get(authorize, params={
        "client_id": client_id, "redirect_uri": callback, "response_type": "code", "scope": "openid sync:write",
        "state": state, "code_challenge": digest, "code_challenge_method": "S256",
    }, timeout=10, allow_redirects=False)
    if browser.status_code not in {200, 302, 303, 307, 308}:
        raise RuntimeError(f"Sync authorization page: HTTP {browser.status_code}")
    query = {"clientId": client_id, "redirectUri": callback, "responseType": "code", "scope": "openid sync:write",
             "state": state, "type": "code", "organization": "bsl", "code_challenge_method": "S256",
             "code_challenge": digest}
    app = expect(session.get(AUTH + "/api/get-app-login", params=query, timeout=10), 200, "Sync client lookup").json()
    if app.get("status") != "ok" or not app.get("data", {}).get("name"):
        raise RuntimeError("Casdoor did not recognize the Sync client")
    signed = expect(session.post(AUTH + "/api/login", params=query, json={
        "application": app["data"]["name"], "organization": "bsl", "username": "pilot",
        "password": Path("/opt/casador/private/pilot-password").read_text().strip(),
        "type": "code", "signinMethod": "Password",
    }, timeout=10), 200, "Sync pilot login").json()
    if signed.get("status") != "ok" or not isinstance(signed.get("data"), str):
        raise RuntimeError("Casdoor pilot login did not issue an authorization code")
    token_url = provider_url(discovery["token_endpoint"])
    tokens = expect(session.post(token_url, data={
        "grant_type": "authorization_code", "client_id": client_id, "code": signed["data"],
        "code_verifier": verifier, "redirect_uri": callback,
    }, timeout=10), 200, "Sync PKCE token exchange").json()

    def bearer(value):
        return {"Authorization": "Bearer " + value}

    expect(session.get(status_url, headers=bearer(tokens["id_token"]), timeout=8), 401, "Sync ID token rejection")
    written = expect(session.get(status_url, headers=bearer(tokens["access_token"]), timeout=8), 404, "authorized Sync status")
    if written.text.strip() != "unknown sync project":
        raise RuntimeError("authenticated request did not reach the Sync API")
    expect(session.post(ORIGIN + "/bsl/mcp", json={}, headers=bearer(tokens["access_token"]), timeout=8), 401,
           "Sync access token outside its audience")
    refreshed = expect(session.post(token_url, data={"grant_type": "refresh_token", "client_id": client_id,
                      "refresh_token": tokens["refresh_token"]}, timeout=10), 200, "Sync token refresh").json()
    expect(session.get(status_url, headers=bearer(refreshed["access_token"]), timeout=8), 404, "refreshed Sync status")
    print("PASS HTTPS Sync discovery, browser endpoint, PKCE, refresh, token scope and audience", flush=True)
    return refreshed["access_token"]


def main(package, existing_client_id):
    if socket.gethostname() != "aitest" or not (ROOT / ".bsl-prototype").is_file():
        raise RuntimeError("expected the aitest BSL deployment")
    if OVERRIDE.exists() or SYNC_NGINX.exists():
        raise RuntimeError("a Sync deployment already exists")
    compose = ("docker", "compose", "-p", "bsl-sync", "-f", "compose.yaml")
    sync_compose = (*compose, "-f", OVERRIDE.name)
    (package / "hub").chmod(0o555)
    (package / "hub.test").chmod(0o555)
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
    discovery = expect(session.get(ISSUER + "/.well-known/openid-configuration", timeout=8), 200, "Casdoor discovery").json()
    if discovery.get("issuer") != ISSUER or "S256" not in discovery.get("code_challenge_methods_supported", []):
        raise RuntimeError("Casdoor did not advertise the expected issuer and PKCE")

    loc = BSL_NGINX.read_bytes()
    limits = LIMITS_NGINX.read_bytes()
    if INCLUDE.encode() in loc or b"zone=bsl_sync:" in limits or b"zone=bsl_sync_conn:" in limits:
        raise RuntimeError("Sync Nginx configuration already exists")
    sync_limits = [line for line in (package / "bsl-limits.conf").read_bytes().splitlines() if b"zone=bsl_sync" in line]
    if len(sync_limits) != 2:
        raise RuntimeError("expected two Sync limit zones")
    backup = Path("/opt/bsl/backups") / datetime.now(timezone.utc).strftime("sync-%Y%m%dT%H%M%S%fZ")
    backup.mkdir(mode=0o700)
    for path in (ROOT / "compose.yaml", BSL_NGINX, LIMITS_NGINX):
        shutil.copy2(path, backup / path.name)
    shutil.copytree(package / "hub-src", backup / "candidate-hub")
    call("install", "-d", "-m", "0750", "-o", "65532", "-g", "65532", str(STATE))
    registration = {}
    client_id = existing_client_id
    if not client_id:
        response = session.post(provider_url(discovery["registration_endpoint"]),
            json=json.loads((package / "bsl-sync-client-registration.json").read_bytes()), timeout=12)
        if response.status_code not in {200, 201}:
            raise RuntimeError(f"Sync registration: HTTP {response.status_code}")
        registration = response.json()
        client_id = registration.get("client_id", "")
    try:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", client_id):
            raise RuntimeError("Casdoor returned an invalid public client ID")
        print(f"Sync public client ID: {client_id}", flush=True)
        template = (package / "compose.sync.yaml").read_text(encoding="utf-8")
        placeholder = '"${BSL_SYNC_CLIENT_ID:?register the dedicated public Casdoor client}"'
        if template.count(placeholder) != 1:
            raise RuntimeError("expected one Compose placeholder for the client ID")
        (ROOT / "hub").rename(backup / "hub")
        (backup / "candidate-hub").rename(ROOT / "hub")
        replace(OVERRIDE, template.replace(placeholder, json.dumps(client_id)).encode())
        call(*sync_compose, "config", "-q")
        replace(SYNC_NGINX, (package / "bsl-sync-locations.conf").read_bytes())
        replace(LIMITS_NGINX, limits.rstrip() + b"\n" + b"\n".join(sync_limits) + b"\n")
        replace(BSL_NGINX, loc.rstrip() + b"\n\n" + INCLUDE.encode() + b"\n")
        call("nginx", "-t")
        call(*sync_compose, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "hub")
        ready = wait_http(session, "http://127.0.0.1:18550/sync", "Hub discovery before the Nginx reload")
        if ready.json().get("client_id") != client_id:
            raise RuntimeError("Hub did not start with the expected Sync client")
        call("systemctl", "reload", "nginx")
        session.close()
        wait_http(session, RESOURCE, "public discovery after the Nginx reload")
        verify_sync(session, discovery, client_id)
        expect(session.get(ORIGIN + "/mcp", timeout=8), 401, "InvestBots public MCP")
        call("python3", str(ROOT / "check_oauth.py"), "--server-loopback", "--expect-version", "0.3.1", timeout=90)
    except Exception:
        OVERRIDE.unlink(missing_ok=True)
        if (backup / "hub").is_dir():
            if (ROOT / "hub").exists():
                (ROOT / "hub").rename(backup / "failed-hub")
            (backup / "hub").rename(ROOT / "hub")
        replace(BSL_NGINX, loc)
        replace(LIMITS_NGINX, limits)
        SYNC_NGINX.unlink(missing_ok=True)
        call("nginx", "-t")
        call("systemctl", "reload", "nginx")
        call(*compose, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "hub")
        uri = urlsplit(registration.get("registration_client_uri", ""))
        if uri.path.startswith("/bsl/auth/api/oauth/register/") and registration.get("registration_access_token"):
            response = session.delete("http://127.0.0.1:18551" + uri.path, timeout=8,
                headers={"Authorization": "Bearer " + registration["registration_access_token"]})
            print(f"Sync registration rollback HTTP {response.status_code}", flush=True)
        raise
    print(f"Published {RESOURCE}. Rollback files: {backup}", flush=True)


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("apply as the aitest administrator")
    main(Path(sys.argv[1]).resolve(strict=True), sys.argv[2] if len(sys.argv) > 2 else "")

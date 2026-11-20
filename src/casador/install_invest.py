"""Publish InvestBots' existing MCP behind its own Casdoor OAuth resource on aitest."""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import time

import requests

from configure_invest import new_session, provision, rpc, verify
from configure_directory import admin_session

ROOT = Path("/opt/casador")
PRIVATE = ROOT / "private"
SOURCE = Path(__file__).resolve().parent
ORIGIN = "https://myvpn.mytunnel.org"
INTERNAL = "http://127.0.0.1:18552"
API = "http://127.0.0.1:18551/bsl/auth/api/"
IMAGE = "bsl-shared-auth:0.2.0"
NGINX = Path("/etc/nginx/snippets")
INVEST_CONF = NGINX / "investbots-mcp-locations.conf"
BSL_CONF = NGINX / "bsl-locations.conf"


def compose(*args):
    subprocess.run(["docker", "compose", "--profile", "investbots", *args], cwd=ROOT, check=True, timeout=60)


def atomic(path, content):
    staging = path.with_name(path.name + ".casador-next")
    staging.write_bytes(content)
    shutil.copystat(path, staging)
    os.replace(staging, path)


def tested_nginx():
    subprocess.run(["nginx", "-t"], check=True)
    subprocess.run(["systemctl", "reload", "nginx"], check=True)


@contextmanager
def local_tls():
    original = socket.getaddrinfo
    def resolve(host, *args, **kwargs):
        return original("127.0.0.1" if host == "myvpn.mytunnel.org" else host, *args, **kwargs)
    socket.getaddrinfo = resolve
    try:
        yield
    finally:
        socket.getaddrinfo = original


def wait_for_challenge(base):
    with new_session() as session:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                response = session.get(base + "/mcp", timeout=2, allow_redirects=False)
                if response.status_code == 401 and "oauth-protected-resource/mcp" in response.headers.get("WWW-Authenticate", ""):
                    return
            except (requests.ConnectionError, requests.Timeout):
                pass
            time.sleep(0.4)
    raise RuntimeError("InvestBots gateway did not challenge with OAuth")


def backup(old_invest, old_bsl):
    path = ROOT / "backups" / datetime.now(timezone.utc).strftime("investbots-oauth-%Y%m%dT%H%M%S%fZ")
    path.mkdir(mode=0o700, parents=True)
    (path / INVEST_CONF.name).write_bytes(old_invest)
    (path / BSL_CONF.name).write_bytes(old_bsl)
    with sqlite3.connect(f"file:{ROOT}/data/casdoor.db?mode=ro", uri=True) as db, sqlite3.connect(path / "casdoor.db") as copy:
        db.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Casdoor backup integrity check failed")
    (path / "casdoor.db").chmod(0o600)
    return path


def ensure_isolated_issuer(used_session, invest_bearer):
    result = rpc(used_session, ORIGIN + "/bsl/mcp", invest_bearer, "tools/list", {})
    if result.status_code not in (401, 403):
        raise RuntimeError("BSL accepted an InvestBots access token")


def main():
    if os.getuid() != 0 or subprocess.check_output(["hostname", "-s"], text=True).strip() != "aitest":
        raise SystemExit("expected the authorised aitest host")
    if not re.fullmatch(r"/opt/bsl/casador-auth-test\.[a-zA-Z0-9]+", str(SOURCE.parent)):
        raise SystemExit("expected the verified release directory")
    proof = (SOURCE.parent / "invest-check.log").read_text()
    image = subprocess.check_output(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], text=True).strip()
    if "INVESTBOTS OAUTH ACCEPTANCE PASSED" not in proof or image not in proof.splitlines():
        raise SystemExit("gateway image differs from the accepted build")
    old_invest, old_bsl = INVEST_CONF.read_bytes(), BSL_CONF.read_bytes()
    if b"location = /mcp {\n    return 404;" not in old_invest:
        raise SystemExit("existing InvestBots route differs from the expected closed route")
    bsl_text = old_bsl.decode()
    allowed_org = "orgs/bsl/(\\.well-known/|login/oauth/authorize$)"
    registration = "if ($arg_organization != bsl) { return 403; }"
    if bsl_text.count(allowed_org) != 1 or bsl_text.count(registration) != 1:
        raise SystemExit("existing Casdoor ingress has changed")
    new_bsl = bsl_text.replace(allowed_org, "orgs/(bsl|investbots)/(\\.well-known/|login/oauth/authorize$)").replace(
        registration, 'if ($arg_organization !~ "^(bsl|investbots)$") { return 403; }'
    ).encode()
    new_invest = (SOURCE / "investbots-mcp-locations.conf").read_bytes()
    snapshot = backup(old_invest, old_bsl)
    with admin_session(API, PRIVATE) as admin:
        user = provision(admin, API, PRIVATE)
    changed = False
    try:
        compose("config", "-q")
        compose("up", "-d", "--no-deps", "--no-build", "investbots-auth")
        wait_for_challenge(INTERNAL)
        verify(INTERNAL, ORIGIN, API, user)
        # Only open the external route after the running gateway has rejected anonymous calls.
        changed = True
        atomic(BSL_CONF, new_bsl)
        atomic(INVEST_CONF, new_invest)
        tested_nginx()
        with local_tls():
            wait_for_challenge(ORIGIN)
            with new_session() as session:
                discovery = session.get(ORIGIN + "/.well-known/oauth-authorization-server/bsl/auth/orgs/investbots", timeout=5)
                discovery.raise_for_status()
                assert discovery.json()["issuer"] == ORIGIN + "/bsl/auth/orgs/investbots"
                login = session.get(ORIGIN + "/bsl/auth/orgs/investbots/login/oauth/authorize", timeout=8)
                assert login.status_code == 200, "public OAuth sign-in page unavailable"
            verify(ORIGIN, ORIGIN, ORIGIN + "/bsl/auth/api/", user, management_api=API,
                   after_access=ensure_isolated_issuer)
        subprocess.run(["python3", "/opt/bsl/prototype/check_oauth.py", "--server-loopback",
                        "--expect-version", "0.1.0"], cwd="/opt/bsl/prototype", check=True, timeout=90)
    except BaseException:
        if changed:
            atomic(INVEST_CONF, old_invest)
            atomic(BSL_CONF, old_bsl)
            tested_nginx()
        compose("stop", "investbots-auth")
        raise
    shutil.copy2(SOURCE / "investbots-mcp-locations.conf", ROOT / "investbots-mcp-locations.conf")
    print(f"InvestBots OAuth published and verified through HTTPS. Rollback files: {snapshot}", flush=True)


if __name__ == "__main__":
    main()

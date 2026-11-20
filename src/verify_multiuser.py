"""Real OAuth and BSL LS acceptance check, using only a disposable Compose project."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time

import requests

from configure_directory import UID, admin_session, api, configure_application, set_webhook

STAGE = Path.cwd()
NAME = "bsl-stage"
ORIGIN = "https://bsl-stage.example.invalid"
RESOURCE = ORIGIN + "/bsl/mcp"
AUTH = "http://127.0.0.1:28551/bsl/auth"
HUB = "http://127.0.0.1:28550"
API = AUTH + "/api/"
CALLBACK = "http://127.0.0.1:49179/callback"
WORK = STAGE / "workspaces"
PRIVATE = STAGE / "private"
DB = STAGE / "casdoor/data/casdoor.db"


def stage_compose(stage, *args):
    return subprocess.check_output([
        "docker", "compose", "-p", NAME, "-f", "compose.yaml", "-f", "casador/compose.yaml",
        "-f", "compose.test.json", *args,
    ], cwd=stage, text=True, timeout=75)


def compose(*args):
    return stage_compose(STAGE, *args)


def new_session():
    session = requests.Session()
    session.trust_env = False
    return session


def wrote_private(file, contents, uid=0):
    with open(PRIVATE / file, "x", opener=lambda path, flags: os.open(path, flags, 0o400)) as out:
        out.write(contents)
    os.chown(PRIVATE / file, uid, uid)


def prepare():
    PRIVATE.mkdir(mode=0o700)
    WORK.mkdir(mode=0o770)
    os.chown(WORK, 0, UID)
    WORK.chmod(0o770)
    DB.parent.mkdir(mode=0o700, parents=True)
    os.chown(DB.parent, 1000, 1000)
    admin = secrets.token_urlsafe(24)
    wrote_private("admin-password", admin)
    organization = {"owner": "admin", "name": "bsl", "displayName": "BSL Stage", "passwordType": "bcrypt",
                    "defaultApplication": "bsl-pilot", "defaultTokenFormat": "JWT",
                    "useOrganizationIssuer": True, "dcrPolicy": "open"}
    app = {"owner": "admin", "name": "bsl-pilot", "displayName": "BSL Stage OAuth", "organization": "bsl",
           "cert": "cert-built-in", "type": "All", "enablePassword": True, "enableSignUp": False,
           "tokenFormat": "JWT", "expireInHours": 1, "clientId": secrets.token_hex(16),
           "clientSecret": secrets.token_urlsafe(32), "grantTypes": ["authorization_code", "refresh_token"],
           "signinMethods": [{"name": "Password", "rule": "All"}],
           "scopes": [{"name": "bsl:read", "displayName": "Read BSL projects"}]}
    wrote_private("init_data.json", json.dumps({"organizations": [organization], "applications": [app]}), 1000)
    wrote_private("app.conf", f"""appname = casdoor
httpport = 8000
runmode = prod
copyrequestbody = true
driverName = sqlite
dataSourceName = file:/data/casdoor.db?cache=shared
dbName = casdoor
origin = {ORIGIN}/bsl/auth
basePath = /bsl/auth
isDemoMode = false
showSql = false
enableErrorMask = true
initDataFile = /init_data.json
initDataNewOnly = true
logConfig = {{"adapter":"console"}}
initAdminPassword = {admin}
""", 1000)
    (STAGE / "compose.test.json").write_text(json.dumps({
        "networks": {"auth": {"name": "bsl-stage_auth", "external": False}},
        "services": {
            "casdoor": {"volumes": [f"{DB.parent}:/data"], "restart": "no"},
            "bsl": {"restart": "no"}, "hub": {"restart": "no"},
        },
    }), encoding="utf-8")
    (STAGE / ".env").write_text(f"""CASDOOR_PORT=28551
BSL_HUB_PORT=28550
BSL_DATA_ROOT={STAGE}
BSL_ORIGIN={ORIGIN}
BSL_HUB_IMAGE=bsl-shared-auth:0.2.0
BSL_DISTRIBUTION=/opt/bsl/prototype/vendor/bsl-language-server
""", encoding="utf-8")


def until(predicate, label, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (requests.ConnectionError, requests.Timeout):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"timeout: {label}")


def create_user(admin, username):
    password = secrets.token_urlsafe(24)
    api(admin, "POST", "add-user", api_url=API, json={
        "owner": "bsl", "name": username, "displayName": username, "type": "normal-user", "password": password,
    })
    result = api(admin, "GET", "get-user", api_url=API, params={"id": f"bsl/{username}"})["data"]
    assert re.fullmatch(r"[a-f0-9-]{36}", result["id"]), "Casdoor user ID is missing"
    return username, password, result["id"]


def fixture(subject, project, name, function):
    file = WORK / subject / project / name
    file.parent.mkdir(parents=True)
    file.write_text(f"Функция {function}() Экспорт\n    Возврат 1;\nКонецФункции\n", encoding="utf-8")


def status(admin, user, forbidden):
    api(admin, "POST", "update-user", api_url=API,
        params={"id": f"bsl/{user[0]}", "columns": "is_forbidden"},
        json={"owner": "bsl", "name": user[0], "isForbidden": forbidden})


def webhook_delivered(event):
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=2) as connection:
        return connection.execute(
            "select count(*) from webhook_event where event_type=? and last_status_code=200",
            (event,),
        ).fetchone()[0]


def oauth_grant(client, user, audience=RESOURCE, scope="openid profile bsl:read", *, api_url=API, org="bsl"):
    verifier = secrets.token_urlsafe(48)
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = {
        "clientId": client, "redirectUri": CALLBACK, "responseType": "code",
        "scope": scope, "state": secrets.token_urlsafe(24), "type": "code", "organization": org,
        "code_challenge_method": "S256", "code_challenge": digest, "resource": audience,
    }
    with new_session() as session:
        app = api(session, "GET", "get-app-login", api_url=api_url, params=query)["data"]
        signed = api(session, "POST", "login", api_url=api_url, params=query, json={
            "application": app["name"], "organization": org, "username": user[0],
            "password": user[1], "type": "code", "signinMethod": "Password",
        })
        response = session.post(api_url + "login/oauth/access_token", data={
            "grant_type": "authorization_code", "client_id": client, "code": signed["data"],
            "code_verifier": verifier, "redirect_uri": CALLBACK, "resource": audience,
        }, timeout=12)
        assert response.status_code == 200 and "access_token" in response.json(), "PKCE token exchange failed"
        return response.json()


MCP_HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


def mcp_call(session, token, method, params):
    return session.post(HUB + "/bsl/mcp", headers={**MCP_HEADERS, "Authorization": "Bearer " + token},
                        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=42)


def tool(session, token, name, args, *, denied=False):
    response = mcp_call(session, token, "tools/call", {"name": name, "arguments": args})
    assert response.status_code == 200, f"HTTP {response.status_code} on {name}"
    result = response.json()["result"]
    if denied:
        assert result.get("isError") and "structuredContent" not in result, f"{name} did not reject the input"
        return None
    assert not result.get("isError"), "MCP tool failed: " + name + " | " + str(result.get("content", []))[:200]
    return result["structuredContent"]


def registered_projects():
    container = compose("ps", "-q", "bsl").strip()
    ip = subprocess.check_output(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container], text=True).strip()
    with new_session() as session:
        endpoint = f"http://{ip}:8080/mcp"
        session.headers.update({"Accept": MCP_HEADERS["Accept"]})

        def request(method, params, call_id=None):
            body = {"jsonrpc": "2.0", "method": method, "params": params}
            if call_id is not None:
                body["id"] = call_id
            with session.post(endpoint, json=body, timeout=4, stream=True) as response:
                response.raise_for_status()
                session_id = response.headers.get("Mcp-Session-Id")
                if session_id:
                    session.headers["Mcp-Session-Id"] = session_id
                if call_id is None:
                    return None
                if "text/event-stream" not in response.headers.get("Content-Type", ""):
                    return response.json()
                for line in response.iter_lines(chunk_size=1):
                    if line.startswith(b"data:"):
                        value = json.loads(line[5:])
                        if str(value.get("id")) == str(call_id):
                            return value
                raise RuntimeError("missing internal MCP result")

        request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "bsl-check", "version": "1"}}, 1)
        session.headers["MCP-Protocol-Version"] = "2025-11-25"
        request("notifications/initialized", {})
        result = request("tools/call", {"name": "list_workspace_folders", "arguments": {}}, 2)
        if session.headers.get("Mcp-Session-Id"):
            session.delete(endpoint, timeout=4).close()
        return {folder["uri"] for folder in json.loads(result["result"]["content"][0]["text"])["workspaceFolders"]}


def confirm_file(session, token, name, file="Module.bsl", **args):
    result = tool(session, token, "document_symbols", {"file": file, **args})
    assert result["file"] == file and [sym["name"] for sym in result["symbols"]] == [name], "unexpected symbols"


def verify(admin, session, secret, owner_a):
    challenge = session.post(HUB + "/bsl/mcp", json={}, timeout=5)
    assert challenge.status_code == 401 and "resource_metadata" in challenge.headers["WWW-Authenticate"]
    denied = session.post(HUB + "/internal/casdoor/webhook", json={}, timeout=4)
    assert denied.status_code == 401, "unsigned callback accepted"

    before = webhook_delivered("add-user")
    owner_b = create_user(admin, "second-owner")
    until(lambda: (WORK / owner_b[2]).is_dir() and webhook_delivered("add-user") > before, "provisioning from Casdoor webhook")
    print("PASS real Casdoor add-user webhook delivered, owner directory provisioned", flush=True)

    fixture(owner_a[2], "demo", "Module.bsl", "ВерсияПрототипа")
    fixture(owner_a[2], "private-a", "src/Вложенный.bsl", "ВложенныйМодуль")
    fixture(owner_b[2], "demo", "Module.bsl", "ВторойВладелец")
    (WORK / owner_b[2] / "demo/Link.bsl").symlink_to(WORK / owner_a[2] / "private-a/src/Вложенный.bsl")

    registration = session.post(API + "oauth/register", params={"organization": "bsl"}, json={
        "client_name": "Disposable BSL Stage", "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"],
        "response_types": ["code"],
    }, timeout=10)
    assert registration.status_code in {200, 201}, "DCR failed"
    client = registration.json()["client_id"]
    tokens_a = oauth_grant(client, owner_a)
    access_a = tokens_a["access_token"]
    access_b = oauth_grant(client, owner_b)["access_token"]
    init = mcp_call(session, access_a, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                     "clientInfo": {"name":"acceptance","version":"1"}})
    assert init.json()["result"]["serverInfo"]["version"] == "0.2.0"
    listing = mcp_call(session, access_a, "tools/list", {})
    assert sorted(row["name"] for row in listing.json()["result"]["tools"]) == ["document_symbols", "list_projects"]
    assert mcp_call(session, tokens_a["id_token"], "tools/list", {}).status_code == 401
    wrong = oauth_grant(client, owner_a, ORIGIN + "/other")["access_token"]
    assert mcp_call(session, wrong, "tools/list", {}).status_code == 401
    print("PASS DCR + PKCE, MCP protocol, access token type and audience checks", flush=True)

    projects_a = tool(session, access_a, "list_projects", {})["projects"]
    assert projects_a == [{"project": "demo", "files": ["Module.bsl"]},
                          {"project": "private-a", "files": ["src/Вложенный.bsl"]}]
    projects_b = tool(session, access_b, "list_projects", {})
    assert projects_b == {"project": "demo", "files": ["Module.bsl"],
                          "projects": [{"project": "demo", "files": ["Module.bsl"]}]}
    confirm_file(session, access_a, "ВерсияПрототипа", project="demo")
    confirm_file(session, access_a, "ВложенныйМодуль", file="src/Вложенный.bsl", project="private-a")
    confirm_file(session, access_b, "ВторойВладелец")
    tool(session, access_a, "document_symbols", {"file": "Module.bsl"}, denied=True)
    tool(session, access_b, "document_symbols", {"project": "private-a", "file": "src/Вложенный.bsl"}, denied=True)
    tool(session, access_b, "document_symbols", {"project": "demo", "file": "Link.bsl"}, denied=True)
    print("PASS two owners, duplicate demo/Module.bsl, nested files, private project and link isolation", flush=True)
    usage = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}",
                                     "bsl-stage-hub-1", "bsl-stage-casdoor-1", "bsl-stage-bsl-1"], text=True)
    print(usage, end="", flush=True)

    index_a = f"file:///workspaces/{owner_a[2]}/demo/"
    index_b = f"file:///workspaces/{owner_b[2]}/demo/"
    assert {index_a, index_b} <= registered_projects(), "one JVM did not register both workspaces"
    before = webhook_delivered("forbid-user")
    status(admin, owner_b, True)
    assert mcp_call(session, access_b, "tools/list", {}).status_code == 401, "blocked user retained a preissued token"
    confirm_file(session, access_a, "ВерсияПрототипа", project="demo")
    until(lambda: webhook_delivered("forbid-user") > before and index_b not in registered_projects(), "index release")
    assert index_a in registered_projects() and (WORK / owner_b[2] / "demo/Module.bsl").is_file()
    print("PASS previously issued token blocked on next request, second owner's index released, source retained", flush=True)

    status(admin, owner_b, False)
    refreshed = oauth_grant(client, owner_b)["access_token"]
    confirm_file(session, refreshed, "ВторойВладелец")
    api(admin, "POST", "delete-user", api_url=API, json={"owner": "bsl", "name": owner_b[0]})
    assert mcp_call(session, refreshed, "tools/list", {}).status_code == 401
    until(lambda: index_b not in registered_projects(), "remove deleted user's index")
    assert (WORK / owner_b[2] / "demo/Module.bsl").is_file()
    print("PASS restored account works with new token, deleted account loses access and keeps files", flush=True)

    set_webhook(admin, secret, "off", API)
    owner_c = create_user(admin, "periodic-owner")
    until(lambda: (WORK / owner_c[2]).is_dir(), "periodic provisioning without webhook")
    set_webhook(admin, secret, "stage", API)
    print("PASS periodic reconciliation when webhook is disabled", flush=True)

    compose("restart", "hub")
    until(lambda: session.get(HUB + "/healthz", timeout=2).ok, "Hub restart")
    compose("restart", "bsl")
    until(lambda: index_a not in registered_projects(), "fresh Language Server after restart", seconds=40)
    confirm_file(session, access_a, "ВерсияПрототипа", project="demo")
    assert index_a in registered_projects()
    print("PASS Hub and BSL LS restart, workspace registered again on request", flush=True)


def main():
    if os.getuid() != 0 or not re.fullmatch(r"/opt/bsl/multiuser-test\.[a-zA-Z0-9]+", str(STAGE)):
        raise SystemExit("run only in an isolated aitest test directory")
    image = subprocess.check_output([
        "docker", "image", "inspect", "bsl-shared-auth:0.2.0", "--format", "{{.Id}}",
    ], text=True).strip()
    print(image, flush=True)
    prepare()
    try:
        compose("up", "-d", "--no-build", "casdoor")
        with new_session() as session:
            until(lambda: session.get(AUTH + "/api/health", timeout=2).ok, "fresh Casdoor")
            with admin_session(API, PRIVATE) as admin:
                owner_a = create_user(admin, "pilot")
                secret = configure_application(admin, API, PRIVATE)
                set_webhook(admin, secret, "stage", API)
            # v4.29 starts the delivery worker only if a webhook exists at startup.
            compose("restart", "casdoor")
            until(lambda: session.get(AUTH + "/api/health", timeout=2).ok, "Casdoor webhook worker startup")
            with admin_session(API, PRIVATE) as admin:
                compose("up", "-d", "--no-build", "bsl", "hub")
                until(lambda: session.get(HUB + "/healthz", timeout=2).ok, "Go Hub")
                until(lambda: (WORK / owner_a[2]).is_dir(), "startup provisioning")
                verify(admin, session, secret, owner_a)
        print("MULTIUSER ACCEPTANCE PASSED", flush=True)
    finally:
        (STAGE / "hub-test.log").write_text(compose("logs", "--no-color", "hub"), encoding="utf-8")
        compose("down", "--timeout", "6")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, RuntimeError) as exc:
        sys.exit(str(exc) or "isolated acceptance check failed")

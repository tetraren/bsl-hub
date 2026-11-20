"""Provision the InvestBots OAuth tenant and exercise the authorized MCP methods."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from configure_directory import api
from verify_multiuser import CALLBACK, MCP_HEADERS, new_session, oauth_grant

ORG = "investbots"
SCOPE = "investbots:use"
APP = "investbots-oauth"
USERNAME = "invest-pilot"


def secret_file(path, generate):
    if not path.exists():
        with open(path, "x", opener=lambda name, flags: os.open(name, flags, 0o400)) as file:
            file.write(generate() + "\n")
    return path.read_text().strip()


def provision(admin, api_url, private):
    lookup = {"id": "admin/" + ORG}
    org = api(admin, "GET", "get-organization", api_url=api_url, params=lookup)["data"]
    if org is None:
        api(admin, "POST", "add-organization", api_url=api_url, json={
            "owner": "admin", "name": ORG, "displayName": "InvestBots",
            "passwordType": "bcrypt", "defaultApplication": APP, "useOrganizationIssuer": True,
            "defaultTokenFormat": "JWT", "dcrPolicy": "open",
        })
    elif not org.get("useOrganizationIssuer") or org.get("defaultApplication") != APP or org.get("dcrPolicy") != "open":
        raise RuntimeError("existing InvestBots organization has different OAuth settings")
    app = api(admin, "GET", "get-application", api_url=api_url,
              params={"id": "admin/" + APP, "organization": ORG})["data"]
    if app is None:
        api(admin, "POST", "add-application", api_url=api_url, json={
            "owner": "admin", "name": APP, "organization": ORG, "displayName": "InvestBots",
            "cert": "cert-built-in", "type": "All", "enablePassword": True, "enableSignUp": False,
            "tokenFormat": "JWT", "expireInHours": 1, "clientId": secrets.token_hex(16),
            "clientSecret": secrets.token_urlsafe(32), "grantTypes": ["authorization_code", "refresh_token"],
            "signinMethods": [{"name": "Password", "rule": "All"}],
            "scopes": [{"name": SCOPE, "displayName": "Use InvestBots MCP"}],
        })
    elif app.get("organization") != ORG or app.get("enableSignUp")             or SCOPE not in [scope.get("name") for scope in app.get("scopes", [])]:
        raise RuntimeError("existing InvestBots application has different permissions")
    params = {"id": f"{ORG}/{USERNAME}"}
    user = api(admin, "GET", "get-user", api_url=api_url, params=params)["data"]
    binding = private / "invest-pilot-owner"
    password_path = private / "invest-pilot-password"
    if user is not None and (not binding.exists() or not password_path.exists() or binding.read_text().strip() != user["id"]):
        raise RuntimeError("refusing to adopt an existing InvestBots user")
    password = secret_file(password_path, lambda: secrets.token_urlsafe(24))
    if user is None:
        if binding.exists():
            raise RuntimeError("previous InvestBots user no longer exists")
        api(admin, "POST", "add-user", api_url=api_url, json={
            "owner": ORG, "name": USERNAME, "displayName": "InvestBots Pilot", "type": "normal-user",
            "password": password,
        })
        user = api(admin, "GET", "get-user", api_url=api_url, params=params)["data"]
        secret_file(binding, lambda: user["id"])
    if user.get("owner") != ORG or user.get("isAdmin") or user.get("isForbidden") or user.get("isDeleted"):
        raise RuntimeError("InvestBots pilot is not an active ordinary user")
    print("InvestBots OAuth organization, application and ordinary pilot account ready", flush=True)
    return USERNAME, password, user["id"]


@contextmanager
def test_client(api_url, organization=ORG, *, management_api=None):
    with new_session() as session:
        registered = session.post(api_url + "oauth/register", params={"organization": organization}, json={
            "client_name": "Temporary OAuth acceptance",
            "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"], "response_types": ["code"],
        }, timeout=10)
        if registered.status_code not in (200, 201):
            raise RuntimeError(f"OAuth client registration returned HTTP {registered.status_code}")
        result = registered.json()
        try:
            yield result["client_id"]
        finally:
            ident = urlsplit(result["registration_client_uri"]).path.rsplit("/", 1)[-1]
            cleanup = session.delete((management_api or api_url) + "oauth/register/" + ident,
                                     headers={"Authorization": "Bearer " + result["registration_access_token"]},
                                     timeout=10)
            if cleanup.status_code != 204:
                raise RuntimeError("temporary OAuth client was not removed")


def rpc(session, resource, bearer, name, params):
    headers = dict(MCP_HEADERS)
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    return session.post(resource, headers=headers, json={
        "jsonrpc": "2.0", "id": 1, "method": name, "params": params,
    }, timeout=20, allow_redirects=False)


def verify(endpoint, public_origin, api_url, user, *, management_api=None, after_access=None):
    resource = public_origin + "/mcp"
    with new_session() as session, test_client(api_url, management_api=management_api) as client:
        outside = rpc(session, endpoint + "/mcp", None, "tools/list", {})
        assert outside.status_code == 401 and "resource_metadata=" in outside.headers["WWW-Authenticate"]
        meta = session.get(endpoint + "/.well-known/oauth-protected-resource/mcp", timeout=5).json()
        assert meta["resource"] == resource and meta["scopes_supported"] == [SCOPE]
        assert meta["authorization_servers"] == [public_origin + "/bsl/auth/orgs/investbots"]
        jwt = oauth_grant(client, user, resource, f"openid profile {SCOPE}", api_url=api_url, org=ORG)
        access = jwt["access_token"]
        assert rpc(session, endpoint + "/mcp", jwt["id_token"], "tools/list", {}).status_code == 401
        wrong = oauth_grant(client, user, public_origin + "/bsl/mcp", f"openid profile {SCOPE}",
                            api_url=api_url, org=ORG)["access_token"]
        assert rpc(session, endpoint + "/mcp", wrong, "tools/list", {}).status_code == 401
        fewer = oauth_grant(client, user, resource, "openid profile", api_url=api_url, org=ORG)["access_token"]
        assert rpc(session, endpoint + "/mcp", fewer, "tools/list", {}).status_code == 403
        info = rpc(session, endpoint + "/mcp", access, "initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "oauth-check", "version": "1"},
        })
        assert info.status_code == 200 and info.json()["result"]["serverInfo"]["name"] == "InvestBots tools"
        listing = rpc(session, endpoint + "/mcp", access, "tools/list", {})
        assert "get_service_status" in {tool["name"] for tool in listing.json()["result"]["tools"]}
        status = rpc(session, endpoint + "/mcp", access, "tools/call", {"name": "get_service_status", "arguments": {}})
        result = status.json()["result"]
        assert status.status_code == 200 and not result.get("isError"), "InvestBots status call failed"
        value = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        print("PASS InvestBots get_service_status via Casdoor OAuth. Version:", value["version"], flush=True)
        print("PASS anonymous, ID token, wrong audience and missing scope rejected", flush=True)
        if after_access:
            after_access(session, access)

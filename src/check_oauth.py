"""Exercise a real DCR + S256 authorization code on aitest. Print only outcomes."""
import argparse
import base64
import hashlib
import json
import secrets
import socket
from pathlib import Path
from urllib.parse import urlsplit

import requests

parser = argparse.ArgumentParser()
parser.add_argument("--https", action="store_true")
parser.add_argument("--server-loopback", action="store_true", help="verify the public certificate and Nginx locally on aitest")
parser.add_argument("--expect-version")
parser.add_argument("--password-file", type=Path)
args = parser.parse_args()
if args.server_loopback:
    args.https = True
    resolve = socket.getaddrinfo
    def local_route(host, *params, **kw):
        return resolve("127.0.0.1" if host == "myvpn.mytunnel.org" else host, *params, **kw)
    socket.getaddrinfo = local_route
origin = "https://myvpn.mytunnel.org"
auth = origin + "/bsl/auth" if args.https else "http://127.0.0.1:18551/bsl/auth"
hub = origin if args.https else "http://127.0.0.1:18550"
resource = origin + "/bsl/mcp"
s = requests.Session()
s.trust_env = False
def url(endpoint):
    if not endpoint.startswith(origin + "/bsl/auth/"):
        raise RuntimeError("unexpected OAuth endpoint origin")
    return auth + endpoint[len(origin + "/bsl/auth"):]

def response(r, label):
    if r.status_code >= 400:
        raise RuntimeError(f"{label}: HTTP {r.status_code} {r.json().get('error','') if 'json' in r.headers.get('content-type','') else ''}")
    data = r.json()
    if data.get("status") == "error":
        raise RuntimeError(label + ": " + str(data.get("msg","error"))[:200])
    return data

challenge = s.post(hub+"/bsl/mcp",json={},timeout=6)
assert challenge.status_code==401 and "resource_metadata" in challenge.headers["WWW-Authenticate"]
meta=response(s.get(hub+"/.well-known/oauth-protected-resource/bsl/mcp",timeout=6),"protected resource")
assert meta["resource"]==resource
issuer=meta["authorization_servers"][0]
discovery=response(s.get(url(issuer)+"/.well-known/openid-configuration",timeout=6),"discovery")
assert discovery["issuer"]==issuer and "S256" in discovery["code_challenge_methods_supported"]
print("PASS 401, protected resource discovery, issuer, S256",flush=True)

callback="http://127.0.0.1:49179/callback"
registration=response(s.post(url(discovery["registration_endpoint"]),json={
    "client_name":"BSL disposable integration check","redirect_uris":[callback],
    "token_endpoint_auth_method":"none","grant_types":["authorization_code"],"response_types":["code"]},timeout=10),"DCR")
client=registration["client_id"]
password_file = args.password_file or Path("/opt/casador/private/pilot-password")
if args.password_file is None and not password_file.is_file():
    password_file = Path("private/pilot-password")

def grant(audience):
    verifier=secrets.token_urlsafe(48)
    digest=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state=secrets.token_urlsafe(24)
    query={"clientId":client,"redirectUri":callback,"responseType":"code","scope":"openid profile bsl:read",
           "state":state,"type":"code","organization":"bsl","code_challenge_method":"S256","code_challenge":digest,"resource":audience}
    app=response(s.get(auth+"/api/get-app-login",params=query,timeout=12),"client lookup")["data"]
    signed=response(s.post(auth+"/api/login",params=query,json={
        "application":app["name"],"organization":"bsl","username":"pilot","password":password_file.read_text().strip(),
        "type":"code","signinMethod":"Password"},timeout=12),"pilot sign-in")
    if not isinstance(signed.get("data"),str):
        raise RuntimeError("login requires interactive step")
    token=response(s.post(url(discovery["token_endpoint"]),data={
        "grant_type":"authorization_code","client_id":client,"code":signed["data"],"code_verifier":verifier,
        "redirect_uri":callback,"resource":audience},timeout=12),"code exchange")
    return token

def call(token,method,params,num=1):
    return s.post(hub+"/bsl/mcp",headers={"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"},
        json={"jsonrpc":"2.0","id":num,"method":method,"params":params},timeout=45)

try:
    tokens=grant(resource)
    print("PASS DCR, pilot sign-in and Authorization Code + PKCE",flush=True)
    assert call(tokens["id_token"],"tools/list",{}).status_code in {401,403}
    assert call(grant(origin+"/other")["access_token"],"tools/list",{}).status_code in {401,403}
    print("PASS ID token and wrong audience rejected",flush=True)
    access=tokens["access_token"]
    init=response(call(access,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"acceptance","version":"1"}}),"MCP initialize")
    assert init["result"]["serverInfo"]["name"]=="BSL Sync Hub"
    if args.expect_version:
        assert init["result"]["serverInfo"]["version"] == args.expect_version
    listed=response(call(access,"tools/list",{}),"tools/list")
    assert sorted(t["name"] for t in listed["result"]["tools"])==["document_symbols","list_projects"]
    def tool(name,arguments):
        return response(call(access,"tools/call",{"name":name,"arguments":arguments}),name)["result"]
    projects=tool("list_projects",{})["structuredContent"]
    assert projects["project"]=="demo" and projects["files"]==["Module.bsl"]
    if args.expect_version == "0.2.0":
        assert projects["projects"]==[{"project":"demo","files":["Module.bsl"]}]
    for arguments in [{"project":"other","file":"Module.bsl"},{"project":"demo","file":"other.bsl"}]:
        assert tool("document_symbols",arguments).get("isError")
    result=tool("document_symbols",{"project":"demo","file":"Module.bsl"})
    if result.get("isError"):
        message = result.get("content", [{}])[0].get("text", "MCP tool error")
        raise RuntimeError("BSL document_symbols: " + message[:200])
    assert result["structuredContent"]["symbols"][0]["name"]=="ВерсияПрототипа"
    print("PASS MCP initialize, explicit tool list, ownership, BSL LS returned ВерсияПрототипа",flush=True)
finally:
    # The management endpoint of this disposable DCR client stays private.
    adminurl=registration.get("registration_client_uri","")
    if adminurl and "registration_access_token" in registration:
        path=urlsplit(adminurl).path
        if "/api/oauth/register/" in path:
            out=s.delete("http://127.0.0.1:18551"+path,headers={"Authorization":"Bearer "+registration["registration_access_token"]},timeout=8)
            print("Disposable client cleanup HTTP",out.status_code)

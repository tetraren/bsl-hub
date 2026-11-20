"""Test the InvestBots gateway with the disposable Casdoor and read-only MCP calls."""

from pathlib import Path
import re
import subprocess
import sys

from configure_invest import ORG, api, provision, rpc, verify
from configure_directory import admin_session
from verify_multiuser import new_session, stage_compose, until

API = "http://127.0.0.1:28551/bsl/auth/api/"
ORIGIN = "https://bsl-stage.example.invalid"
ENDPOINT = "http://127.0.0.1:28552"
CONTAINER = "bsl-invest-auth-stage"
IMAGE = "bsl-shared-auth:0.2.0"


def main(stage):
    if (not re.fullmatch(r"/opt/bsl/multiuser-test\.[a-zA-Z0-9]+", str(stage))
            or "MULTIUSER ACCEPTANCE PASSED" not in (stage / "verify.log").read_text()):
        raise SystemExit("expected the verified disposable Casdoor directory")
    image = subprocess.check_output(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], text=True).strip()
    print(image, flush=True)
    def compose(*args):
        stage_compose(stage, *args)

    proxy_started = False
    try:
        compose("up", "-d", "--no-build", "casdoor")
        with new_session() as session:
            until(lambda: session.get(API + "health", timeout=2).ok, "isolated Casdoor")
        with admin_session(API, stage / "private") as admin:
            user = provision(admin, API, stage / "private")
            command = ["docker", "run", "-d", "--rm", "--name", CONTAINER, "--network", "host",
                       "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--memory", "48m", "--user", "65532:65532"]
            for key, value in {
                "RESOURCE": ORIGIN + "/mcp", "ISSUER": ORIGIN + "/bsl/auth/orgs/investbots",
                "JWKS": "http://127.0.0.1:28551/bsl/auth/.well-known/jwks", "USERINFO": API + "userinfo",
                "MCP_UPSTREAM": "http://127.0.0.1:8082/mcp", "MCP_LISTEN": "127.0.0.1:28552",
            }.items():
                command += ["--env", f"{key}={value}"]
            subprocess.check_output([*command, image], text=True, timeout=25)
            proxy_started = True
            with new_session() as session:
                until(lambda: session.get(ENDPOINT + "/healthz", timeout=2).ok, "isolated InvestBots gateway")

            def verify_block(session, token):
                params = {"id": f"{ORG}/{user[0]}", "columns": "is_forbidden"}
                body = {"owner": ORG, "name": user[0], "isForbidden": True}
                api(admin, "POST", "update-user", api_url=API, params=params, json=body)
                try:
                    assert rpc(session, ENDPOINT + "/mcp", token, "tools/list", {}).status_code == 401
                    print("PASS immediate InvestBots token rejection after account block", flush=True)
                finally:
                    api(admin, "POST", "update-user", api_url=API, params=params, json={**body, "isForbidden": False})
            verify(ENDPOINT, ORIGIN, API, user, after_access=verify_block)
        print("INVESTBOTS OAUTH ACCEPTANCE PASSED", flush=True)
    finally:
        if proxy_started:
            subprocess.run(["docker", "stop", "--timeout", "3", CONTAINER], check=True, timeout=20)
        compose("down")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

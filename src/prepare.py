"""Initialise the isolated pilot on aitest. Run as root in /opt/bsl/prototype."""
import json
import os
from pathlib import Path
import secrets
import shutil
import uuid

root = Path("/opt/bsl/prototype")
if Path.cwd() != root or not (root / ".bsl-prototype").is_file():
    raise SystemExit("unexpected deployment directory")
private = root / "private"
private.mkdir(mode=0o700, exist_ok=True)
data = Path("/opt/bsl/casdoor/data")
data.mkdir(parents=True, mode=0o700, exist_ok=True)
os.chown(data, 1000, 1000)
project = Path("/opt/bsl/workspaces/pilot/demo")
project.mkdir(parents=True, exist_ok=True)
shutil.copyfile("demo/Module.bsl", project / "Module.bsl")

def secret(name, generate):
    path = private / name
    if not path.exists():
        with open(path, "x", opener=lambda p, f: os.open(p, f, 0o600)) as out:
            out.write(generate() + "\n")
    return path.read_text().strip()

sub = secret("pilot-sub", lambda: str(uuid.uuid4()))
os.chmod(private / "pilot-sub", 0o444)
admin = secret("admin-password", lambda: secrets.token_urlsafe(32))
pilot = secret("pilot-password", lambda: secrets.token_urlsafe(24))
org = {"owner": "admin", "name": "bsl", "displayName": "BSL Sync Hub",
       "passwordType": "bcrypt", "useOrganizationIssuer": True, "dcrPolicy": "open",
       "defaultApplication": "bsl-pilot", "defaultTokenFormat": "JWT"}
app = {"owner":"admin", "name":"bsl-pilot", "displayName":"BSL Sync Hub", "organization":"bsl",
       "cert":"cert-built-in", "type":"All", "category":"Default", "enablePassword":True,
       "enableSignUp":False, "tokenFormat":"JWT", "expireInHours":1,
       "clientId":secret("app-id",lambda:secrets.token_hex(16)),
       "clientSecret":secret("app-secret",lambda:secrets.token_urlsafe(32)),
       "grantTypes":["authorization_code","refresh_token"], "signinMethods":[{"name":"Password","rule":"All"}],
       "scopes":[{"name":"bsl:read","displayName":"Read pilot BSL project"}]}
user = {"owner":"bsl","name":"pilot","id":sub,"displayName":"BSL Pilot","type":"normal-user","password":pilot}
config = """appname = casdoor
httpport = 8000
runmode = prod
copyrequestbody = true
driverName = sqlite
dataSourceName = file:/data/casdoor.db?cache=shared
dbName = casdoor
origin = https://myvpn.mytunnel.org/bsl/auth
basePath = /bsl/auth
isDemoMode = false
showSql = false
enableErrorMask = true
initDataFile = /init_data.json
initDataNewOnly = true
logConfig = {"adapter":"console"}
initAdminPassword = """ + admin + "\n"
for filename, content in [("app.conf",config), ("init_data.json",json.dumps({"organizations":[org],"applications":[app],"users":[user]}))]:
    path = private / filename
    path.write_text(content)
    path.chmod(0o400)
    os.chown(path, 1000, 1000)

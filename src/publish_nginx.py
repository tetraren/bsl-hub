"""Add the BSL include to the selected TLS vhost, validating and rolling back on failure."""
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import tempfile
import os

base = Path("/opt/bsl/prototype")
if Path.cwd()!=base:
    raise SystemExit("unexpected working directory")
site = Path("/etc/nginx/sites-enabled/default").resolve(strict=True)
if site!=Path("/opt/acme-dns01/nginx-site.conf"):
    raise SystemExit("TLS site changed; review the active configuration")
marker = "    include /etc/nginx/snippets/investbots-mcp-locations.conf;"
directive = "    include /etc/nginx/snippets/bsl-locations.conf;"
old = site.read_bytes()
config = old.decode()
if config.count(marker)!=1 or "server_name myvpn.mytunnel.org;" not in config:
    raise SystemExit("unexpected TLS configuration")
pairs = [(Path("nginx/bsl-locations.conf"),Path("/etc/nginx/snippets/bsl-locations.conf")),
         (Path("nginx/bsl-auth-proxy.conf"),Path("/etc/nginx/snippets/bsl-auth-proxy.conf")),
         (Path("nginx/bsl-limits.conf"),Path("/etc/nginx/conf.d/bsl-limits.conf"))]
if directive not in config and any(dest.exists() for _,dest in pairs):
    raise SystemExit("BSL destination already exists outside the managed include")
def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        out.write(data)
        temp=Path(out.name)
    if path.exists():
        shutil.copystat(path,temp)
    else:
        temp.chmod(0o644)
    os.replace(temp,path)
subprocess.run(["nginx","-t"],check=True)
archive=Path("/opt/bsl/backups") / datetime.now(timezone.utc).strftime("nginx-%Y%m%dT%H%M%S%fZ")
archive.mkdir(mode=0o700,parents=True)
shutil.copy2(site,archive/"nginx-site.conf")
for _,dest in pairs:
    if dest.exists():
        shutil.copy2(dest,archive/dest.name)
try:
    for src,dest in pairs:
        data = src.read_bytes()
        if dest.name == "bsl-locations.conf" and dest.exists():
            # The shared Casdoor installer and Sync installer own the following locations.
            marker = b"location = /.well-known/oauth-authorization-server/bsl/auth/orgs/bsl {"
            previous = dest.read_bytes()
            if previous.count(marker) != 1 or data.count(marker) != 1:
                raise RuntimeError("cannot identify the existing shared OAuth locations")
            data = data.split(marker)[0] + marker + previous.split(marker)[1]
        replace(dest,data)
    if directive not in config:
        replace(site,config.replace(marker,marker+"\n"+directive).encode())
    subprocess.run(["nginx","-t"],check=True)
    subprocess.run(["systemctl","reload","nginx"],check=True)
except BaseException:
    replace(site,old)
    for _,dest in pairs:
        previous=archive/dest.name
        if previous.exists():
            replace(dest,previous.read_bytes())
        else:
            dest.unlink(missing_ok=True)
    subprocess.run(["nginx","-t"],check=True)
    subprocess.run(["systemctl","reload","nginx"],check=True)
    raise
print("Applied, rollback files:",archive)

"""Read the real MCP tool schemas on the internal Docker network."""
import json
import subprocess
import requests

container = subprocess.check_output(["docker","compose","ps","-q","bsl"],text=True).strip()
ip = subprocess.check_output(["docker","inspect","-f","{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",container],text=True).strip()
url = f"http://{ip}:8080/mcp"
s = requests.Session()
s.headers.update({"Accept":"application/json, text/event-stream"})

def post(method, params, number=None):
    msg = {"jsonrpc":"2.0","method":method,"params":params}
    if number:
        msg["id"] = number
    response = s.post(url,json=msg,timeout=45,stream=True)
    response.raise_for_status()
    if "Mcp-Session-Id" in response.headers:
        s.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
    if not number:
        response.close()
        return
    with response:
        if "text/event-stream" in response.headers.get("content-type",""):
            for line in response.iter_lines(chunk_size=1):
                if line.startswith(b"data:"):
                    return json.loads(line[5:])
        return response.json()

print(post("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bsl-probe","version":"1"}},1))
s.headers["MCP-Protocol-Version"]="2025-11-25"
post("notifications/initialized",{})
tools = post("tools/list",{},2)
for tool in tools["result"]["tools"]:
    if tool["name"] in {"document_symbols","register_workspace_folder","list_workspace_folders"}:
        print(tool["name"],json.dumps(tool["inputSchema"],ensure_ascii=False))

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type mcpRawEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"params"`
}

func isDataToolName(name string) bool {
	return name == dataToolList || name == dataToolInfo || name == dataToolQuery
}

func dataToolDefinitions(privacyMasked bool) []map[string]any {
	readOnly := map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	}
	queryDesc := "Execute a read-only 1C query language SELECT (supports temp tables with ПОМЕСТИТЬ and packages returning the last SELECT; no writes or transactions) against a registered live 1C infobase."
	textParamDesc := "1C query language text. Use ПРЕДСТАВЛЕНИЕ(Field) explicitly when human-readable presentations of refs are needed."
	if privacyMasked {
		queryDesc += " PRIVACY MODE ACTIVE: business string fields (names, PII, comments, all string fields of information registers) are deterministically obfuscated as «str:xxxxxxxx» tokens; refs ({type, uuid}), numbers, booleans, dates, enums, UUIDs, standard object Код/Номер/ВерсияДанных/Артикул, and Наименование of code-less helper catalogs (ДлинаКода=0) remain intact. Do not filter WHERE clauses by «str:...» tokens—filter by ref params ({type:'ref', ref_type, uuid}) instead."
		textParamDesc = "1C query language text. Note: when privacy_mode='masked', business string columns (including ПРЕДСТАВЛЕНИЕ(...)) are returned as deterministic «str:xxxxxxxx» tokens; prefer selecting refs, numbers, enums, dates, and standard Код/Номер/ВерсияДанных/Артикул."
	}
	return []map[string]any{
		{
			"name":        dataToolList,
			"description": "List registered live 1C infobase data sources (data_source_id, linked repositories, transport, privacy_mode, current state).",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			"annotations": readOnly,
		},
		{
			"name":        dataToolInfo,
			"description": "Ping a live 1C infobase data source via BSLDataMCP to get platform version, configuration name/version, extension_version, active extensions, lock mode, and privacy status.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"data_source_id": map[string]any{
						"type":        "string",
						"description": "Target data_source_id returned by bsl_data_list.",
					},
				},
				"required": []string{"data_source_id"},
			},
			"annotations": readOnly,
		},
		{
			"name":        dataToolQuery,
			"description": queryDesc,
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"data_source_id": map[string]any{
						"type":        "string",
						"description": "Target data_source_id returned by bsl_data_list.",
					},
					"text": map[string]any{
						"type":        "string",
						"description": textParamDesc,
					},
					"params": map[string]any{
						"type":        "object",
						"description": "Optional query parameters. Primitives pass directly; typed objects: {type:'date',value:'YYYY-MM-DDTHH:MM:SS'}, {type:'ref',ref_type:'СправочникСсылка.Имя',uuid:'...'}, {type:'enum',enum_type:'ПеречислениеСсылка.Имя',value:'...'}, {type:'uuid',value:'...'}.",
					},
					"max_rows": map[string]any{
						"type":        "integer",
						"description": "Maximum rows to return (default 100, hard max 1000).",
					},
					"max_bytes": map[string]any{
						"type":        "integer",
						"description": "Maximum serialized response size in bytes (default 1048576, hard max 4194304).",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional MCP wait timeout T1 in seconds (default 60).",
					},
				},
				"required": []string{"data_source_id", "text"},
			},
			"annotations": readOnly,
		},
	}
}

func (d *dataHub) handleMCPToolCall(w http.ResponseWriter, r *http.Request, owner string, body []byte) bool {
	if d == nil {
		return false
	}
	var env mcpRawEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Method != "tools/call" || !isDataToolName(env.Params.Name) {
		return false
	}

	// Allow long-running T1 query execution without hitting http.Server.WriteTimeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	var resultObj any
	isErr := false

	switch env.Params.Name {
	case dataToolList:
		resultObj = map[string]any{
			"ok":      true,
			"sources": d.listSourcesForMCP(owner),
		}
	case dataToolInfo:
		var in dataInfoInput
		if len(env.Params.Arguments) > 0 {
			_ = json.Unmarshal(env.Params.Arguments, &in)
		}
		res := d.execute(r.Context(), owner, in.DataSourceID, "ping", nil)
		isErr = !res.OK
		resultObj = flattenDataCallResult(res)
	case dataToolQuery:
		var in dataQueryInput
		if len(env.Params.Arguments) > 0 {
			if err := json.Unmarshal(env.Params.Arguments, &in); err != nil {
				isErr = true
				resultObj = dataCallResult{OK: false, ErrorCode: "invalid_request", Error: "invalid query arguments: " + err.Error()}
				break
			}
		}
		res := d.execute(r.Context(), owner, in.DataSourceID, "query", &in)
		isErr = !res.OK
		resultObj = flattenDataCallResult(res)
	}

	textBytes, _ := json.Marshal(resultObj)
	mcpResult := map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(textBytes),
			},
		},
		"isError": isErr,
	}
	rpcResp := map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(env.ID),
		"result":  mcpResult,
	}
	if len(env.ID) == 0 {
		rpcResp["id"] = nil
	}
	outBytes, _ := json.Marshal(rpcResp)

	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	if prefersSSE(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: message\ndata: "))
		_, _ = w.Write(outBytes)
		_, _ = w.Write([]byte("\n\n"))
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outBytes)
	return true
}

func prefersSSE(accept string) bool {
	lower := strings.ToLower(accept)
	return strings.Contains(lower, "text/event-stream") && !strings.Contains(lower, "application/json")
}

func flattenDataCallResult(res dataCallResult) any {
	if res.OK && len(res.Payload) > 0 && json.Valid(res.Payload) {
		return json.RawMessage(res.Payload)
	}
	return res
}

// injectDataToolsResponse appends bsl_data_* tool schemas to an upstream tools/list response.
func injectDataToolsResponse(resp *http.Response, privacyMasked bool) error {
	if resp == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/event-stream") {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}

	var updated []byte
	if strings.Contains(ct, "text/event-stream") {
		updated = injectDataToolsSSE(raw, privacyMasked)
	} else {
		updated = injectDataToolsJSON(raw, privacyMasked)
	}
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	return nil
}

func injectDataToolsJSON(raw []byte, privacyMasked bool) []byte {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return raw
	}
	tools, ok := result["tools"].([]any)
	if !ok {
		return raw
	}
	existing := make(map[string]bool, len(tools))
	for _, t := range tools {
		if m, ok := t.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				existing[name] = true
			}
		}
	}
	for _, def := range dataToolDefinitions(privacyMasked) {
		if name, _ := def["name"].(string); !existing[name] {
			tools = append(tools, def)
		}
	}
	result["tools"] = tools
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

func injectDataToolsSSE(raw []byte, privacyMasked bool) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				patched := injectDataToolsJSON([]byte(payload), privacyMasked)
				out.WriteString("data: ")
				out.Write(patched)
				out.WriteByte('\n')
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if scanner.Err() != nil {
		return raw
	}
	return out.Bytes()
}

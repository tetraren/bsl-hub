package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

var codeBearingJSONKeys = map[string]bool{
	"text": true, "code": true, "snippet": true, "preview": true,
	"contents": true, "markdown": true, "source": true, "body": true,
	"linetext": true, "line_text": true, "value": true,
}

var codeReadingToolNames = map[string]bool{
	"symbol_text": true, "hover": true, "analyze_file": true,
	"find_references": true, "definition": true, "call_hierarchy": true,
	"document_symbols": true,
}

const codeRedactToolNotice = " CODE PRIVACY ACTIVE: hardcoded secrets in returned BSL code are replaced with BSL_HUB_REDACTED_*_DO_NOT_WRITE placeholders. NEVER write or copy BSL_HUB_REDACTED_* placeholders back into source files."

func shouldRedactMCPToolCall(toolName string) bool {
	if toolName == "" || toolName == "list_workspace_folders" || isDataToolName(toolName) {
		return false
	}
	return true
}

func (r *codeRedactor) redactCodeOrText(s string) (string, bool) {
	red, findings := r.RedactBSL(s)
	// Also run Tier 1 across unquoted text (e.g. Markdown hover, XML, plain snippets outside BSL quotes).
	red2, t1Kinds := r.redactTier1Text(red)
	return red2, (len(findings) > 0 || len(t1Kinds) > 0) && red2 != s
}

func (r *codeRedactor) redactMCPContentText(text string) (string, bool) {
	if !r.active() || text == "" {
		return text, false
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err == nil {
			changed := r.redactJSONValue("", parsed)
			if !changed {
				return text, false
			}
			if out, err := json.Marshal(parsed); err == nil {
				return string(out), true
			}
		}
	}
	return r.redactCodeOrText(text)
}

func (r *codeRedactor) redactJSONValue(parentKey string, v any) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			switch s := child.(type) {
			case string:
				lowK := strings.ToLower(k)
				if codeBearingJSONKeys[lowK] {
					if red, didChange := r.redactCodeOrText(s); didChange {
						node[k] = red
						changed = true
					}
				} else {
					red, kinds := r.redactTier1Text(s)
					if len(kinds) > 0 && red != s {
						node[k] = red
						changed = true
					}
				}
			default:
				if r.redactJSONValue(k, child) {
					changed = true
				}
			}
		}
	case []any:
		lowParent := strings.ToLower(parentKey)
		for i, child := range node {
			switch s := child.(type) {
			case string:
				if codeBearingJSONKeys[lowParent] {
					if red, didChange := r.redactCodeOrText(s); didChange {
						node[i] = red
						changed = true
					}
				} else {
					red, kinds := r.redactTier1Text(s)
					if len(kinds) > 0 && red != s {
						node[i] = red
						changed = true
					}
				}
			default:
				if r.redactJSONValue(parentKey, child) {
					changed = true
				}
			}
		}
	}
	return changed
}

func (r *codeRedactor) redactMCPResponse(resp *http.Response) error {
	if !r.active() || resp == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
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
		updated = r.redactMCPSSE(raw)
	} else {
		updated = r.redactMCPJSON(raw)
	}
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	return nil
}

func (r *codeRedactor) redactMCPJSON(raw []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return raw
	}
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return raw
	}
	changed := false
	if content, ok := result["content"].([]any); ok {
		for _, item := range content {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := m["text"].(string); ok {
				if red, didChange := r.redactMCPContentText(text); didChange {
					m["text"] = red
					changed = true
				}
			}
		}
	}
	if sc, ok := result["structuredContent"]; ok {
		if r.redactJSONValue("", sc) {
			changed = true
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

func (r *codeRedactor) redactMCPSSE(raw []byte) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 8<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				patched := r.redactMCPJSON([]byte(payload))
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

// annotateCodeToolsListResponse appends a clear non-write warning for BSL_HUB_REDACTED_*
// placeholders to code-reading tools in tools/list when code redaction is active.
func annotateCodeToolsListResponse(resp *http.Response) error {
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
		updated = annotateCodeToolsListSSE(raw)
	} else {
		updated = annotateCodeToolsListJSON(raw)
	}
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	return nil
}

func annotateCodeToolsListJSON(raw []byte) []byte {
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
	changed := false
	for _, item := range tools {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if !codeReadingToolNames[name] {
			continue
		}
		desc, _ := m["description"].(string)
		if !strings.Contains(desc, codeRedactMarkerPrefix) {
			m["description"] = desc + codeRedactToolNotice
			changed = true
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return out
}

func annotateCodeToolsListSSE(raw []byte) []byte {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				patched := annotateCodeToolsListJSON([]byte(payload))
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

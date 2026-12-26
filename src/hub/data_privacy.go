package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	dataPrivacyPolicyDefaultOn  = "default_on"
	dataPrivacyPolicyEnforced   = "enforced"
	dataPrivacyPolicyDefaultOff = "default_off"

	dataPrivacyModeMasked = "masked"
	dataPrivacyModeOff    = "off"

	dataRequiredProtocolV2 = 2
	dataSafeStringMaxRunes = 150
)

var (
	isoDatePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?)?$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	errSingleQuotedPattern = regexp.MustCompile(`'[^'\r\n]{2,}'`)
	errURLPassPattern      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:)([^@\s/]+)(@)`)
	errConnPwdPattern      = regexp.MustCompile(`(?i)\b(Pwd|Password|Пароль)\s*=\s*(?:"[^"]*"|'[^']*'|[^;\s]+)`)
)

type dataPrivacyEngine struct {
	policy     string
	masterSalt []byte
	ephemeral  bool
}

func newDefaultDataPrivacyEngine() *dataPrivacyEngine {
	salt := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, salt)
	return &dataPrivacyEngine{
		policy:     dataPrivacyPolicyDefaultOn,
		masterSalt: salt,
		ephemeral:  true,
	}
}

func parseDataPrivacyPolicy(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", dataPrivacyPolicyDefaultOn:
		return dataPrivacyPolicyDefaultOn, nil
	case dataPrivacyPolicyEnforced:
		return dataPrivacyPolicyEnforced, nil
	case dataPrivacyPolicyDefaultOff:
		return dataPrivacyPolicyDefaultOff, nil
	default:
		return "", fmt.Errorf("invalid BSL_DATA_PRIVACY_POLICY %q (expected default_on, enforced, or default_off)", raw)
	}
}

func normalizePrivacyModeInput(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return "", nil
	case dataPrivacyModeMasked:
		return dataPrivacyModeMasked, nil
	case dataPrivacyModeOff:
		return dataPrivacyModeOff, nil
	default:
		return "", fmt.Errorf("invalid privacy_mode %q (expected masked, off, or empty)", raw)
	}
}

func loadDataPrivacyEngineFromEnv(stateDir string) (*dataPrivacyEngine, error) {
	policy, err := parseDataPrivacyPolicy(os.Getenv("BSL_DATA_PRIVACY_POLICY"))
	if err != nil {
		return nil, err
	}

	saltFile := strings.TrimSpace(os.Getenv("BSL_DATA_PRIVACY_SALT_FILE"))
	if saltFile != "" {
		salt, err := readPrivacySaltFile(saltFile)
		if err != nil {
			return nil, fmt.Errorf("read BSL_DATA_PRIVACY_SALT_FILE: %w", err)
		}
		return &dataPrivacyEngine{policy: policy, masterSalt: salt}, nil
	}

	stateDir = strings.TrimSpace(stateDir)
	if stateDir != "" {
		autoPath := filepath.Join(stateDir, "data-privacy.salt")
		salt, err := loadOrCreatePrivacySaltFile(autoPath)
		if err != nil {
			return nil, fmt.Errorf("init privacy salt %s: %w", autoPath, err)
		}
		return &dataPrivacyEngine{policy: policy, masterSalt: salt}, nil
	}

	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	log.Printf("WARN: BSL_DATA_PRIVACY_SALT_FILE and state directory are unset; using ephemeral in-memory privacy salt (pseudonym tokens will change after restart)")
	return &dataPrivacyEngine{policy: policy, masterSalt: salt, ephemeral: true}, nil
}

func decodePrivacySalt(raw []byte) ([]byte, error) {
	if len(raw) == 32 {
		return slices.Clone(raw), nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, errors.New("privacy salt file must contain a 32-byte key (raw, 64-char hex, or base64)")
}

func readPrivacySaltFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodePrivacySalt(raw)
}

func loadOrCreatePrivacySaltFile(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		return decodePrivacySalt(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".data-privacy-salt-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = tmp.Chmod(0600)
	if _, err := tmp.WriteString(hex.EncodeToString(salt) + "\n"); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		// Another concurrent startup may have written the file first; try reading it.
		if existing, readErr := readPrivacySaltFile(path); readErr == nil {
			return existing, nil
		}
		return nil, err
	}
	cleanup = false
	return salt, nil
}

func (e *dataPrivacyEngine) enforced() bool {
	return e != nil && e.policy == dataPrivacyPolicyEnforced
}

func (e *dataPrivacyEngine) effectiveMode(requested string) string {
	if e == nil {
		return dataPrivacyModeMasked
	}
	if e.policy == dataPrivacyPolicyEnforced {
		return dataPrivacyModeMasked
	}
	switch strings.ToLower(strings.TrimSpace(requested)) {
	case dataPrivacyModeMasked:
		return dataPrivacyModeMasked
	case dataPrivacyModeOff:
		return dataPrivacyModeOff
	default:
		if e.policy == dataPrivacyPolicyDefaultOff {
			return dataPrivacyModeOff
		}
		return dataPrivacyModeMasked
	}
}

func (e *dataPrivacyEngine) sourceSalt(ibKey string) []byte {
	norm := strings.ToLower(strings.TrimSpace(ibKey))
	mac := hmac.New(sha256.New, e.masterSalt)
	mac.Write([]byte("bsl-data-source-v1:"))
	mac.Write([]byte(norm))
	return mac.Sum(nil)
}

func (e *dataPrivacyEngine) hashInfobaseID(ibKey string) string {
	norm := strings.ToLower(strings.TrimSpace(ibKey))
	if norm == "" {
		return ""
	}
	mac := hmac.New(sha256.New, e.masterSalt)
	mac.Write([]byte("bsl-data-ib-v1:"))
	mac.Write([]byte(norm))
	return "ib:" + hex.EncodeToString(mac.Sum(nil)[:4])
}

func (e *dataPrivacyEngine) maskString(salt []byte, val string) string {
	if val == "" {
		return ""
	}
	if strings.TrimSpace(val) == "" {
		return fmt.Sprintf("«ws:%d»", utf8.RuneCountInString(val))
	}
	norm := strings.TrimRight(val, " ")
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(norm))
	return "«str:" + hex.EncodeToString(mac.Sum(nil)[:4]) + "»"
}

func isSafeTemporalOrUUID(s string) bool {
	if len(s) < 10 || len(s) > 40 {
		return false
	}
	return isoDatePattern.MatchString(s) || uuidPattern.MatchString(s)
}

func sanitizeDataErrorText(msg string) string {
	if msg == "" {
		return ""
	}
	out := errURLPassPattern.ReplaceAllString(msg, "${1}«redacted»${3}")
	out = errConnPwdPattern.ReplaceAllString(out, "${1}=«redacted»")
	out = errSingleQuotedPattern.ReplaceAllString(out, "'«redacted»'")
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func decodeJSONWithNumbers(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func jsonIntField(doc map[string]any, key string) int {
	v, ok := doc[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case json.Number:
		i, err := strconv.Atoi(n.String())
		if err == nil {
			return i
		}
		if f, err := n.Float64(); err == nil {
			return int(f)
		}
	case float64:
		return int(n)
	case int:
		return n
	}
	return 0
}

func jsonStringField(doc map[string]any, key string) string {
	if s, ok := doc[key].(string); ok {
		return s
	}
	return ""
}

func upgradeRequiredMessage(extVer string) string {
	extVer = strings.TrimSpace(extVer)
	if extVer == "" {
		extVer = "0.1.0"
	}
	return fmt.Sprintf("Обновите расширение BSLDataMCP в базе до версии 0.2.0+ (обнаружена версия %s)", extVer)
}

func buildUpgradeRequiredResult(sourceID, extVer string) dataCallResult {
	msg := upgradeRequiredMessage(extVer)
	return dataCallResult{
		OK:             false,
		StatusCode:     http.StatusPreconditionRequired,
		DataSourceID:   sourceID,
		ErrorCode:      "extension_upgrade_required",
		Error:          msg,
		AutomaticRetry: false,
	}
}

func (e *dataPrivacyEngine) transformQueryResult(
	res dataCallResult,
	sourceID, expectedIBID, cachedIBID, cachedExtVer, requestedMode string,
	maskColumns []string,
) dataCallResult {
	mode := e.effectiveMode(requestedMode)
	if !res.OK {
		if mode == dataPrivacyModeMasked {
			res.Error = sanitizeDataErrorText(res.Error)
			if len(res.Payload) > 0 {
				if doc, err := decodeJSONWithNumbers(res.Payload); err == nil {
					delete(doc, "infobase_id")
					if errStr := jsonStringField(doc, "error"); errStr != "" {
						doc["error"] = sanitizeDataErrorText(errStr)
					}
					if b, err := json.Marshal(doc); err == nil {
						res.Payload = json.RawMessage(b)
					}
				}
			}
		}
		return res
	}
	if len(res.Payload) == 0 {
		return res
	}

	doc, err := decodeJSONWithNumbers(res.Payload)
	if err != nil {
		if mode == dataPrivacyModeMasked {
			return dataCallResult{
				OK:           false,
				DataSourceID: sourceID,
				ErrorCode:    "privacy_error",
				Error:        "failed to parse query payload for obfuscation",
			}
		}
		return res
	}

	protoVer := jsonIntField(doc, "protocol_version")
	extVer := firstNonEmpty(jsonStringField(doc, "extension_version"), cachedExtVer)
	rawIBID := jsonStringField(doc, "infobase_id")

	// Always strip internal transport metadata before returning to MCP.
	rawMeta, hasMeta := doc["column_meta"]
	delete(doc, "column_meta")
	delete(doc, "infobase_id")

	if mode == dataPrivacyModeOff {
		if protoVer >= dataRequiredProtocolV2 {
			unwrapEnumCells(doc)
		}
		doc["privacy"] = map[string]any{
			"mode":               dataPrivacyModeOff,
			"strings_obfuscated": false,
			"enforced":           false,
		}
		if b, err := json.Marshal(doc); err == nil {
			res.Payload = json.RawMessage(b)
		}
		return res
	}

	// Strict v2 requirement when obfuscation is active: refuse incompatible extension cleanly.
	if protoVer < dataRequiredProtocolV2 {
		return buildUpgradeRequiredResult(sourceID, extVer)
	}

	ibKey := firstNonEmpty(expectedIBID, rawIBID, cachedIBID, sourceID)
	salt := e.sourceSalt(ibKey)

	columns, _ := doc["columns"].([]any)
	safeCols := make([]bool, len(columns))
	maskedColSet := make(map[string]bool, len(maskColumns))
	for _, mc := range maskColumns {
		if s := strings.ToLower(strings.TrimSpace(mc)); s != "" {
			maskedColSet[s] = true
		}
	}

	// Strictly match column_meta to columns by index (fail-closed on any length mismatch).
	if hasMeta {
		if metaArr, ok := rawMeta.([]any); ok && len(metaArr) == len(columns) {
			for i, item := range metaArr {
				colName, _ := columns[i].(string)
				if maskedColSet[strings.ToLower(strings.TrimSpace(colName))] {
					continue
				}
				if m, ok := item.(map[string]any); ok {
					if safe, ok := m["safe_string"].(bool); ok && safe {
						safeCols[i] = true
					}
				}
			}
		}
	}

	preservedCols := make([]string, 0)
	for i, safe := range safeCols {
		if safe {
			if name, ok := columns[i].(string); ok {
				preservedCols = append(preservedCols, name)
			}
		}
	}

	maskedCells := 0
	if rows, ok := doc["rows"].([]any); ok {
		for _, r := range rows {
			row, ok := r.([]any)
			if !ok {
				continue
			}
			for colIdx, cell := range row {
				switch v := cell.(type) {
				case map[string]any:
					if enumVal, isEnum := v["$enum"]; isEnum && len(v) == 1 {
						row[colIdx] = enumVal
					}
				case string:
					if v == "" || isSafeTemporalOrUUID(v) {
						continue
					}
					if colIdx < len(safeCols) && safeCols[colIdx] &&
						utf8.RuneCountInString(v) <= dataSafeStringMaxRunes &&
						!strings.ContainsAny(v, "\r\n") {
						continue
					}
					row[colIdx] = e.maskString(salt, v)
					maskedCells++
				}
			}
		}
	}

	doc["privacy"] = map[string]any{
		"mode":               dataPrivacyModeMasked,
		"strings_obfuscated": true,
		"enforced":           e.enforced(),
		"preserved_columns":  preservedCols,
		"masked_cells":       maskedCells,
	}

	outBytes, err := json.Marshal(doc)
	if err != nil {
		return dataCallResult{
			OK:           false,
			DataSourceID: sourceID,
			ErrorCode:    "privacy_error",
			Error:        "failed to encode obfuscated query payload",
		}
	}
	res.Payload = json.RawMessage(outBytes)
	return res
}

func unwrapEnumCells(doc map[string]any) {
	rows, ok := doc["rows"].([]any)
	if !ok {
		return
	}
	for _, r := range rows {
		row, ok := r.([]any)
		if !ok {
			continue
		}
		for colIdx, cell := range row {
			if m, ok := cell.(map[string]any); ok {
				if enumVal, isEnum := m["$enum"]; isEnum && len(m) == 1 {
					row[colIdx] = enumVal
				}
			}
		}
	}
}

func (e *dataPrivacyEngine) transformPingResult(
	res dataCallResult,
	sourceID, expectedIBID, requestedMode string,
) dataCallResult {
	mode := e.effectiveMode(requestedMode)
	if !res.OK {
		if mode == dataPrivacyModeMasked {
			res.Error = sanitizeDataErrorText(res.Error)
		}
		return res
	}
	if len(res.Payload) == 0 {
		return res
	}
	doc, err := decodeJSONWithNumbers(res.Payload)
	if err != nil {
		return res
	}
	protoVer := jsonIntField(doc, "protocol_version")
	extVer := jsonStringField(doc, "extension_version")
	rawIBID := jsonStringField(doc, "infobase_id")

	if mode == dataPrivacyModeMasked {
		delete(doc, "connection_string")
		delete(doc, "connection_string_error")
		delete(doc, "user")
		ibKey := firstNonEmpty(expectedIBID, rawIBID, sourceID)
		if ibKey != "" {
			doc["infobase_id"] = e.hashInfobaseID(ibKey)
		}
		privacyMeta := map[string]any{
			"mode":               dataPrivacyModeMasked,
			"strings_obfuscated": true,
			"enforced":           e.enforced(),
		}
		if protoVer < dataRequiredProtocolV2 {
			privacyMeta["upgrade_required"] = true
			privacyMeta["warning"] = upgradeRequiredMessage(extVer)
		}
		doc["privacy"] = privacyMeta
	} else {
		privacyMeta := map[string]any{
			"mode":               dataPrivacyModeOff,
			"strings_obfuscated": false,
			"enforced":           false,
		}
		if protoVer < dataRequiredProtocolV2 {
			privacyMeta["upgrade_recommended"] = true
		}
		doc["privacy"] = privacyMeta
	}

	if outBytes, err := json.Marshal(doc); err == nil {
		res.Payload = json.RawMessage(outBytes)
	}
	return res
}

func (e *dataPrivacyEngine) sanitizeSourceInfo(info dataSourceInfo, expectedIBID string) dataSourceInfo {
	mode := e.effectiveMode(info.PrivacyMode)
	info.PrivacyMode = mode
	info.PrivacyEnforced = e.enforced()
	if mode == dataPrivacyModeMasked {
		if info.InfobaseID != "" || expectedIBID != "" {
			ibKey := firstNonEmpty(expectedIBID, info.InfobaseID, info.ID)
			info.InfobaseID = e.hashInfobaseID(ibKey)
		}
		if info.LastError != "" {
			info.LastError = sanitizeDataErrorText(info.LastError)
		}
	}
	return info
}

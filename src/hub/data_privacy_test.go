package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDataPrivacyV2MaskingAndDeterministicSalt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BSL_DATA_PRIVACY_POLICY", "default_on")
	t.Setenv("BSL_DATA_PRIVACY_SALT_FILE", "")

	eng1, err := loadDataPrivacyEngineFromEnv(dir)
	if err != nil {
		t.Fatalf("load eng1: %v", err)
	}
	// Reload from persisted salt file -> must produce identical tokens across restarts.
	eng2, err := loadDataPrivacyEngineFromEnv(dir)
	if err != nil {
		t.Fatalf("load eng2: %v", err)
	}

	v2Payload := `{
		"ok": true,
		"extension_version": "0.2.0",
		"protocol_version": 2,
		"infobase_id": "ERP|Srvr=\"sql01\";Ref=\"prod_db\";",
		"columns": ["Ссылка", "Код", "Наименование", "Сумма", "ДатаДок", "ВидДвижения", "Пустая", "Пробелы", "ПаспортНомер", "ДлинныйАртикул"],
		"column_meta": [
			{"safe_string": false},
			{"safe_string": true},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": false},
			{"safe_string": true}
		],
		"rows": [
			[
				{"type":"СправочникСсылка.Контрагенты","uuid":"11111111-2222-3333-4444-555555555555"},
				"00-000123",
				"ООО Ромашка   ",
				12345.67,
				"2026-12-26T10:20:30",
				{"$enum":"Приход"},
				"",
				"   ",
				"4510 123456",
				"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			],
			[
				{"type":"СправочникСсылка.Контрагенты","uuid":"11111111-2222-3333-4444-555555555555"},
				"00-000123",
				"ООО Ромашка",
				99999999999999999,
				"0001-01-01T00:00:00",
				{"$enum":"Расход"},
				{"$null":true},
				"   ",
				"4510 123456",
				"Служебный элемент справочника без кода (ДлинаКода=0), длина до 150 символов"
			]
		],
		"returned_rows": 2,
		"truncated": false
	}`

	res1 := eng1.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(v2Payload)},
		"src1", "", "", "0.2.0", "", nil,
	)
	if !res1.OK {
		t.Fatalf("transform failed: %+v", res1)
	}

	var doc map[string]any
	if err := json.Unmarshal(res1.Payload, &doc); err != nil {
		t.Fatalf("unmarshal output: %v", err)
	}
	if _, leaked := doc["infobase_id"]; leaked {
		t.Fatalf("infobase_id must be stripped from MCP query response")
	}
	if _, leaked := doc["column_meta"]; leaked {
		t.Fatalf("column_meta must be stripped from MCP query response")
	}
	rawOut := string(res1.Payload)
	if strings.Contains(rawOut, "Ромашка") || strings.Contains(rawOut, "4510 123456") || strings.Contains(rawOut, "sql01") {
		t.Fatalf("sensitive string leaked into output: %s", rawOut)
	}
	if !strings.Contains(rawOut, "99999999999999999") {
		t.Fatalf("large integer precision lost: %s", rawOut)
	}

	rows := doc["rows"].([]any)
	r0 := rows[0].([]any)
	r1 := rows[1].([]any)

	// Preserved: Код, number, ISO date, UUID, $enum unwrapped, "", ART-42
	if r0[1] != "00-000123" {
		t.Fatalf("expected Код preserved, got %v", r0[1])
	}
	if r0[4] != "2026-12-26T10:20:30" {
		t.Fatalf("expected ISO date preserved, got %v", r0[4])
	}
	if r1[4] != "0001-01-01T00:00:00" {
		t.Fatalf("expected empty 1C ISO date preserved, got %v", r1[4])
	}
	if r0[5] != "Приход" || r1[5] != "Расход" {
		t.Fatalf("expected $enum unwrapped, got %v / %v", r0[5], r1[5])
	}
	if r0[6] != "" {
		t.Fatalf("expected empty string preserved, got %v", r0[6])
	}
	if r0[7] != "«ws:3»" {
		t.Fatalf("expected whitespace token «ws:3», got %v", r0[7])
	}
	if r1[9] != "Служебный элемент справочника без кода (ДлинаКода=0), длина до 150 символов" {
		t.Fatalf("expected <=150-rune safe_string preserved, got %v", r1[9])
	}
	// Over-150-rune safe_string must still be masked!
	if s, ok := r0[9].(string); !ok || !strings.HasPrefix(s, "«str:") {
		t.Fatalf("expected >150-rune safe_string to be masked, got %v", r0[9])
	}
	// TrimRight normalization: "ООО Ромашка   " == "ООО Ромашка" -> same 8-hex token!
	tok0, _ := r0[2].(string)
	tok1, _ := r1[2].(string)
	if !strings.HasPrefix(tok0, "«str:") || !strings.HasSuffix(tok0, "»") || len(tok0) != len("«str:12345678»") {
		t.Fatalf("unexpected token format: %q", tok0)
	}
	if tok0 != tok1 {
		t.Fatalf("expected TrimRight identical tokens, got %q vs %q", tok0, tok1)
	}

	// Reloaded engine (simulating Hub restart) must produce the EXACT same token for the same infobase!
	res2 := eng2.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(v2Payload)},
		"src_other_id", "", "", "0.2.0", "", nil,
	)
	var doc2 map[string]any
	_ = json.Unmarshal(res2.Payload, &doc2)
	r0b := doc2["rows"].([]any)[0].([]any)
	if r0b[2] != tok0 {
		t.Fatalf("token drifted across restart/re-registration: %v vs %v", r0b[2], tok0)
	}
}

func TestDataPrivacyRefusesOldExtensionV1(t *testing.T) {
	eng := newDefaultDataPrivacyEngine()
	v1Payload := `{"ok":true,"columns":["Наименование"],"rows":[["ООО Секрет"]],"returned_rows":1}`
	res := eng.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(v1Payload)},
		"db1", "", "", "0.1.0", "", nil,
	)
	if res.OK || res.ErrorCode != "extension_upgrade_required" {
		t.Fatalf("expected extension_upgrade_required, got %+v", res)
	}
	if !strings.Contains(res.Error, "Обновите расширение BSLDataMCP") {
		t.Fatalf("expected Russian upgrade message, got %q", res.Error)
	}
	if strings.Contains(string(res.Payload), "Секрет") || strings.Contains(res.Error, "Секрет") {
		t.Fatalf("secret leaked on refusal")
	}

	// With mode=off (when policy is default_on, not enforced), v1 still works cleanly.
	resOff := eng.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(v1Payload)},
		"db1", "", "", "0.1.0", "off", nil,
	)
	if !resOff.OK || !strings.Contains(string(resOff.Payload), "ООО Секрет") {
		t.Fatalf("expected v1 passthrough when privacy_mode=off, got %+v", resOff)
	}
}

func TestDataPrivacyEnforcedPolicyAndMaskColumnsAndFailClosedMeta(t *testing.T) {
	t.Setenv("BSL_DATA_PRIVACY_POLICY", "enforced")
	saltFile := filepath.Join(t.TempDir(), "custom.salt")
	if err := os.WriteFile(saltFile, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BSL_DATA_PRIVACY_SALT_FILE", saltFile)

	eng, err := loadDataPrivacyEngineFromEnv("")
	if err != nil {
		t.Fatalf("load enforced engine: %v", err)
	}
	if !eng.enforced() || eng.effectiveMode("off") != dataPrivacyModeMasked {
		t.Fatalf("enforced policy must override requested off mode")
	}

	// mask_columns overrides safe_string=true
	payload := `{"ok":true,"protocol_version":2,"extension_version":"0.2.0","infobase_id":"B|1","columns":["Код","Номер"],"column_meta":[{"safe_string":true},{"safe_string":true}],"rows":[["CARD-999","DOC-1"]]}`
	res := eng.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(payload)},
		"s1", "", "", "0.2.0", "off", []string{"Код"},
	)
	if !res.OK {
		t.Fatalf("unexpected error: %+v", res)
	}
	if strings.Contains(string(res.Payload), "CARD-999") {
		t.Fatalf("mask_columns failed to mask Код: %s", string(res.Payload))
	}
	if !strings.Contains(string(res.Payload), "DOC-1") {
		t.Fatalf("expected Номер preserved: %s", string(res.Payload))
	}

	// Mismatched column_meta length -> fail-closed (mask all string columns)
	badMeta := `{"ok":true,"protocol_version":2,"extension_version":"0.2.0","infobase_id":"B|1","columns":["Код","Номер"],"column_meta":[{"safe_string":true}],"rows":[["K1","N1"]]}`
	resBad := eng.transformQueryResult(
		dataCallResult{OK: true, Payload: json.RawMessage(badMeta)},
		"s1", "", "", "0.2.0", "", nil,
	)
	if strings.Contains(string(resBad.Payload), `"K1"`) || strings.Contains(string(resBad.Payload), `"N1"`) {
		t.Fatalf("mismatched column_meta must fail-closed, got %s", string(resBad.Payload))
	}
}

func TestDataPrivacyPingListAndErrorSanitization(t *testing.T) {
	eng := newDefaultDataPrivacyEngine()

	// Ping v2 masks connection_string/user and hashes infobase_id
	pingV2 := `{"ok":true,"platform_version":"8.3.25","config_name":"ERP","config_version":"2.5","extension_version":"0.2.0","protocol_version":2,"user":"Администратор","connection_string":"Srvr=sql-prod;Ref=erp_real;","infobase_id":"ERP|Srvr=sql-prod;Ref=erp_real;"}`
	resPing := eng.transformPingResult(dataCallResult{OK: true, Payload: json.RawMessage(pingV2)}, "s1", "", "")
	out := string(resPing.Payload)
	if strings.Contains(out, "sql-prod") || strings.Contains(out, "Администратор") || strings.Contains(out, "erp_real") {
		t.Fatalf("ping leaked sensitive fields: %s", out)
	}
	if !strings.Contains(out, `"ib:`) || !strings.Contains(out, `"ERP"`) {
		t.Fatalf("ping missing hashed infobase_id or config_name: %s", out)
	}

	// Ping v1 adds upgrade_required warning
	pingV1 := `{"ok":true,"extension_version":"0.1.0","infobase_id":"ERP|x"}`
	resPingV1 := eng.transformPingResult(dataCallResult{OK: true, Payload: json.RawMessage(pingV1)}, "s1", "", "")
	if !strings.Contains(string(resPingV1.Payload), "Обновите расширение BSLDataMCP") {
		t.Fatalf("expected upgrade warning on v1 ping: %s", string(resPingV1.Payload))
	}

	// List keeps connection Name, hashes InfobaseID, sanitizes LastError
	info := eng.sanitizeSourceInfo(dataSourceInfo{
		ID:         "erp-main",
		Name:       "Рабочая ERP (тест)",
		InfobaseID: "ERP|Srvr=sql-prod;Ref=erp_real;",
		LastError:  "Conversion failed when converting nvarchar value 'ООО Ромашка' to int; Pwd=TopSecret;",
	}, "")
	if info.Name != "Рабочая ERP (тест)" {
		t.Fatalf("connection Name must stay visible, got %q", info.Name)
	}
	if !strings.HasPrefix(info.InfobaseID, "ib:") || strings.Contains(info.InfobaseID, "sql-prod") {
		t.Fatalf("InfobaseID must be hashed, got %q", info.InfobaseID)
	}
	if strings.Contains(info.LastError, "Ромашка") || strings.Contains(info.LastError, "TopSecret") {
		t.Fatalf("LastError leaked sensitive data: %q", info.LastError)
	}

	// Query error sanitization preserves 1C syntax marker <<?>> while redacting quoted DB value
	errRes := eng.transformQueryResult(
		dataCallResult{
			OK:        false,
			ErrorCode: "query_error",
			Error:     "Ошибка <<?>> converting nvarchar value 'Иванов Иван' to data type int",
			Payload:   json.RawMessage(`{"ok":false,"stage":"execute","error":"converting nvarchar value 'Иванов Иван'"}`),
		},
		"s1", "", "", "0.2.0", "", nil,
	)
	if strings.Contains(errRes.Error, "Иванов") || strings.Contains(string(errRes.Payload), "Иванов") {
		t.Fatalf("error leaked DB string: err=%q payload=%s", errRes.Error, string(errRes.Payload))
	}
	if !strings.Contains(errRes.Error, "<<?>>") {
		t.Fatalf("1C syntax marker lost: %q", errRes.Error)
	}
}

func TestDirectSourceSendsProtocolVersion2InQuery(t *testing.T) {
	var seenProto int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProtocolVersion int `json:"protocol_version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenProto = body.ProtocolVersion
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"protocol_version":2,"extension_version":"0.2.0","infobase_id":"C|1","columns":["Код","Наименование"],"column_meta":[{"safe_string":true},{"safe_string":false}],"rows":[["001","ООО Тест"]],"returned_rows":1}`))
	}))
	defer srv.Close()

	dh := newDataHub()
	if err := dh.registerDirect(directDataSourceConfig{ID: "d1", Name: "D1", URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	res := dh.execute(context.Background(), localOwner, "d1", "query", &dataQueryInput{
		DataSourceID: "d1",
		Text:         "ВЫБРАТЬ Код, Наименование ИЗ Справочник.Контрагенты",
	})
	if seenProto != 2 {
		t.Fatalf("expected Hub to send protocol_version=2, got %d", seenProto)
	}
	if !res.OK || !strings.Contains(string(res.Payload), `"001"`) || strings.Contains(string(res.Payload), "ООО Тест") {
		t.Fatalf("unexpected direct privacy result: %+v / %s", res, string(res.Payload))
	}
}

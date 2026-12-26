package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodeRedactBSLComprehensiveGolden(t *testing.T) {
	r := newDefaultCodeRedactor()

	src := strings.Join([]string{
		`Процедура Подключение()`,
		`	Пароль = "12345";`,
		`	ПустойПароль = "";`,
		`	Заглушка = "***";`,
		`	ШаблонПароля = "<пароль>";`,
		`	Профиль.ПарольSMTP = "SmtpSecret99";`,
		`	Ключ = "ОбычныйКлючТаблицы";`,
		`	КлючAPI = "my-custom-api-secret";`,
		`	ТекстОшибкиПароля = "Неверный пароль пользователя";`,
		`	Заголовки.Вставить("Authorization", "Bearer eyJhbGciOiJIUzI1NiIs.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");`,
		`	Заголовки.Вставить("X-Api-Key", "prod_key_998877");`,
		`	Параметры["ClientSecret"] = "secret_value_42";`,
		`	Стр = Новый Структура("Логин, Пароль", "admin", "StructPass77");`,
		`	Соед = Новый HTTPСоединение("api.example.com", 443, "bot", "HttpPass123", , , Новый ЗащищенноеСоединениеOpenSSL());`,
		`	ФТП = Новый FTPСоединение("ftp.example.com", 21, "user", "FtpPass456");`,
		`	ВебСервис = Новый WSОпределения("https://api.example.com/ws?wsdl", "wsuser", "WsPass789");`,
		`	ЗаписатьДанныеВБезопасноеХранилище(Владелец, "VaultSecret007", "Пароль");`,
		`	УРЛ = "https://service:UrlPass88@api.example.com/v1";`,
		`	СтрокаПодключения = "Srvr=""sql01"";Ref=""erp"";Usr=""sa"";Pwd=""ConnPass55"";";`,
		`	Сообщение = НСтр("ru = 'Неверный пароль'");`,
		`	ЗапросТекст = "ВЫБРАТЬ Пароль ИЗ Справочник.Пользователи";`,
		`	ЗаголовокОбычный = "Basic authentication required";`,
		`	ЗаголовокСекрет = "Basic YWRtaW46U2VjcmV0MTIz";`,
		`	БотТокен = "123456789:ABCDefghIJKLmnopQRSTuvwxYZ123456789";`,
		`	// Пароль = "CommentedOldPass";`,
		`	// Обычный комментарий: если пароль не задан, используем гостевой доступ`,
		`	// https://dev:CommentUrlPass@internal.local/api`,
		`	ИгнорПароль = "KeepMeSafe"; // bsl-secret:ignore`,
		`	СвояСтрока = "ForceSecretHere"; // bsl-secret:redact`,
		`КонецПроцедуры`,
	}, "\n")

	out, findings := r.RedactBSL(src)
	if len(findings) == 0 {
		t.Fatalf("expected findings, got none")
	}

	// Exact line count preserved 1-to-1!
	if strings.Count(out, "\n") != strings.Count(src, "\n") {
		t.Fatalf("line count drifted: got %d, want %d", strings.Count(out, "\n"), strings.Count(src, "\n"))
	}

	// Marker must be XML-safe (no <, >, &, | inside marker)
	if strings.Contains(out, "<BSL_HUB_REDACTED") {
		t.Fatalf("marker must not use angle brackets")
	}

	// All real secrets MUST be gone!
	mustNotContain := []string{
		"12345", "SmtpSecret99", "my-custom-api-secret", "eyJhbGciOiJIUzI1NiIs",
		"prod_key_998877", "secret_value_42", "StructPass77", "HttpPass123",
		"FtpPass456", "WsPass789", "VaultSecret007", "UrlPass88", "ConnPass55",
		"YWRtaW46U2VjcmV0MTIz", "123456789:ABCDefghIJKL", "CommentedOldPass",
		"CommentUrlPass", "ForceSecretHere",
	}
	for _, secret := range mustNotContain {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into redacted output:\n%s", secret, out)
		}
	}

	// Useful algorithm strings, keys, placeholders, URL hosts, comments MUST remain!
	mustContain := []string{
		`ПустойПароль = "";`,
		`Заглушка = "***";`,
		`ШаблонПароля = "<пароль>";`,
		`Ключ = "ОбычныйКлючТаблицы";`,
		`ТекстОшибкиПароля = "Неверный пароль пользователя";`,
		`Заголовки.Вставить("Authorization",`,
		`Заголовки.Вставить("X-Api-Key",`,
		`Параметры["ClientSecret"] =`,
		`Новый Структура("Логин, Пароль", "admin", "BSL_HUB_REDACTED_password_DO_NOT_WRITE")`,
		`https://service:BSL_HUB_REDACTED_url_password_DO_NOT_WRITE@api.example.com/v1`,
		`Srvr=""sql01"";Ref=""erp"";Usr=""sa"";Pwd=""BSL_HUB_REDACTED_conn_password_DO_NOT_WRITE"";`,
		`НСтр("ru = 'Неверный пароль'")`,
		`ВЫБРАТЬ Пароль ИЗ Справочник.Пользователи`,
		`Basic authentication required`,
		`Обычный комментарий: если пароль не задан, используем гостевой доступ`,
		`ИгнорПароль = "KeepMeSafe";`,
		`BSL_HUB_REDACTED_`,
	}
	for _, keep := range mustContain {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected %q preserved in output:\n%s", keep, out)
		}
	}

	// Idempotency: redact(redact(x)) == redact(x)!
	out2, findings2 := r.RedactBSL(out)
	if out2 != out || len(findings2) != 0 {
		t.Fatalf("redaction is not idempotent!\nfindings2=%+v\nwant:\n%s\ngot:\n%s", findings2, out, out2)
	}
}

func TestCodeRedactMultilineAndPEMPreservesLines(t *testing.T) {
	r := newDefaultCodeRedactor()
	src := strings.Join([]string{
		`Процедура Тест()`,
		`	Ключ = "-----BEGIN RSA PRIVATE KEY-----`,
		`	|MIIEpAIBAAKCAQEA1234567890abcdef`,
		`	// промежуточный комментарий`,
		``,
		`	|-----END RSA PRIVATE KEY-----";`,
		`	ТокенДоступа = "строка1`,
		`	|строка2";`,
		`КонецПроцедуры`,
	}, "\n")

	out, findings := r.RedactBSL(src)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %+v", findings)
	}
	if strings.Count(out, "\n") != strings.Count(src, "\n") {
		t.Fatalf("multiline line count changed: got %d, want %d\n%s", strings.Count(out, "\n"), strings.Count(src, "\n"), out)
	}
	if strings.Contains(out, "MIIEpAIBAAKCAQEA") || strings.Contains(out, "строка2") {
		t.Fatalf("multiline secret leaked:\n%s", out)
	}
	out2, _ := r.RedactBSL(out)
	if out2 != out {
		t.Fatalf("multiline redaction not idempotent:\n%s", out2)
	}
}

func TestCodeRedactCustomRulesFile(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	rulesJSON := `{
		"extra_secret_names": ["СпецКодДоступа"],
		"allowlist_literals": ["SAFE_DEMO_PASS"]
	}`
	if err := os.WriteFile(rulesPath, []byte(rulesJSON), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BSL_CODE_REDACT_MODE", "on")
	t.Setenv("BSL_CODE_REDACT_RULES_FILE", rulesPath)

	r, err := loadCodeRedactorFromEnv()
	if err != nil {
		t.Fatalf("loadCodeRedactorFromEnv: %v", err)
	}
	src := "СпецКодДоступа = \"UltraSecret\";\nПароль = \"SAFE_DEMO_PASS\";"
	out, _ := r.RedactBSL(src)
	if strings.Contains(out, "UltraSecret") {
		t.Fatalf("extra_secret_names failed: %s", out)
	}
	if !strings.Contains(out, "SAFE_DEMO_PASS") {
		t.Fatalf("allowlist_literals failed: %s", out)
	}
}

func TestCodeRedactMCPJSONAndSSEAndToolsList(t *testing.T) {
	r := newDefaultCodeRedactor()
	innerDTO, _ := json.Marshal(map[string]any{
		"symbol": "Подключение",
		"text":   "Процедура Подключение()\n\tПароль = \"TopSecret42\";\nКонецПроцедуры",
		"note":   "см. https://u:UrlPwd@host/v1",
	})
	rpc, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"result": map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(innerDTO)},
			},
		},
	})

	patched := r.redactMCPJSON(rpc)
	s := string(patched)
	if strings.Contains(s, "TopSecret42") || strings.Contains(s, "UrlPwd") {
		t.Fatalf("MCP JSON leaked secret: %s", s)
	}
	if !strings.Contains(s, "BSL_HUB_REDACTED_password_DO_NOT_WRITE") || !strings.Contains(s, "BSL_HUB_REDACTED_url_password_DO_NOT_WRITE") {
		t.Fatalf("missing expected markers in MCP JSON: %s", s)
	}

	sse := "event: message\ndata: " + string(rpc) + "\n\n"
	patchedSSE := string(r.redactMCPSSE([]byte(sse)))
	if strings.Contains(patchedSSE, "TopSecret42") || !strings.Contains(patchedSSE, "BSL_HUB_REDACTED_password_DO_NOT_WRITE") {
		t.Fatalf("MCP SSE redaction failed: %s", patchedSSE)
	}

	toolsList := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"symbol_text","description":"Read symbol text."},{"name":"list_workspace_folders","description":"List folders."}]}}`
	annotated := string(annotateCodeToolsListJSON([]byte(toolsList)))
	if !strings.Contains(annotated, "BSL_HUB_REDACTED_*_DO_NOT_WRITE") {
		t.Fatalf("tools/list missing redaction warning: %s", annotated)
	}
}

func TestManagedProxyRedactsCodeResponsesEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		w.Header().Set("Content-Type", "application/json")
		if env.Method == "tools/list" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"symbol_text","description":"Read BSL symbol"}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"text\":\"Процедура X()\\n\\tПароль = \\\"RealProdPass99\\\";\\nКонецПроцедуры\"}"}]}}`))
	}))
	defer upstream.Close()

	target, _ := url.Parse(upstream.URL)
	ma := &managedAnalyzer{
		token:    "hub-secret",
		redactor: newDefaultCodeRedactor(),
	}
	proxy := ma.proxy(target)

	// 1. tools/call response is redacted through ModifyResponse
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"method":"tools/call"}`)))
	req = withManagedScope(req, managedMCPScope{owner: "u1", route: "/mcp", redactToolCall: true})
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	body := rec.Body.String()
	if strings.Contains(body, "RealProdPass99") {
		t.Fatalf("proxy leaked password: %s", body)
	}
	if !strings.Contains(body, "BSL_HUB_REDACTED_password_DO_NOT_WRITE") {
		t.Fatalf("proxy missing redaction marker: %s", body)
	}

	// 2. tools/list response gets DO_NOT_WRITE notice
	reqList := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"method":"tools/list"}`)))
	reqList = withManagedScope(reqList, managedMCPScope{owner: "u1", route: "/mcp", isToolsList: true})
	recList := httptest.NewRecorder()
	proxy.ServeHTTP(recList, reqList)
	if !strings.Contains(recList.Body.String(), "BSL_HUB_REDACTED_*_DO_NOT_WRITE") {
		t.Fatalf("tools/list proxy missing redaction notice: %s", recList.Body.String())
	}
}

func TestCodeRedactRevizorAdditions(t *testing.T) {
	r := newDefaultCodeRedactor()

	src := strings.Join([]string{
		`Процедура Интеграции()`,
		`	Телега = "https://api.telegram.org/bot123456789:ABCDefghIJKLmnopQRSTuvwxYZ12345678-/sendMessage";`,
		`	ЗапросУРЛ = "https://service.ru/api?access_token=tok_secret_1&api_key=key_secret_2&password=pwd_secret_3&format=json&token=tok_secret_4";`,
		`	Архив = Новый ЗаписьZIPФайла("C:\tmp\a.zip", "ZipWritePass99");`,
		`	ЧтениеАрхива = Новый ЧтениеZIPФайла("C:\tmp\a.zip", "ZipReadPass88");`,
		`	АрхивАнгл = New ZipFileWriter("a.zip", "EnZipPass77");`,
		`	Команда1С = "1cv8.exe ENTERPRISE /F C:\db /N ""Админ"" /P ""Pass With Spaces"" /Print";`,
		`	Команда1С2 = "1cv8.exe DESIGNER /N admin /P""TightPwd55"" /DumpIB";`,
		`	КомандаRac = "rac infobase --cluster-pwd=RacClusterSecret --infobase-pwd ""RacDbSecret"" --password=RacPwd";`,
		`	КомандаPG = "PGPASSWORD=PgSuperSecret pg_dump mydb";`,
		`	ПинКод = "0000";`,
		`	APIКлюч = "lat_cyr_api_secret";`,
		`	ПриватныйКлюч = "priv_key_val";`,
		`	КлючШифрования = "enc_key_val";`,
		`	Заголовки.Вставить("Api-Key", "hdr_api_key_val");`,
		`	// Архив = Новый ЗаписьZIPФайла("a.zip", "CommentZipPass");`,
		`КонецПроцедуры`,
	}, "\n")

	out, findings := r.RedactBSL(src)
	if len(findings) == 0 {
		t.Fatalf("expected findings, got none")
	}
	if strings.Count(out, "\n") != strings.Count(src, "\n") {
		t.Fatalf("line count drifted: got %d, want %d", strings.Count(out, "\n"), strings.Count(src, "\n"))
	}

	mustNotContain := []string{
		"123456789:ABCDefgh", "tok_secret_1", "key_secret_2", "pwd_secret_3", "tok_secret_4",
		"ZipWritePass99", "ZipReadPass88", "EnZipPass77", "Pass With Spaces", "TightPwd55",
		"RacClusterSecret", "RacDbSecret", "RacPwd", "PgSuperSecret",
		`"0000"`, "lat_cyr_api_secret", "priv_key_val", "enc_key_val", "hdr_api_key_val", "CommentZipPass",
	}
	for _, secret := range mustNotContain {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into output:\n%s", secret, out)
		}
	}

	mustContain := []string{
		`https://api.telegram.org/botBSL_HUB_REDACTED_token_DO_NOT_WRITE/sendMessage`,
		`format=json`,
		`&token=BSL_HUB_REDACTED_token_DO_NOT_WRITE`,
		`access_token=BSL_HUB_REDACTED_token_DO_NOT_WRITE`,
		`api_key=BSL_HUB_REDACTED_api_key_DO_NOT_WRITE`,
		`password=BSL_HUB_REDACTED_password_DO_NOT_WRITE`,
		`/Print`,
		`/DumpIB`,
		`--cluster-pwd=BSL_HUB_REDACTED_password_DO_NOT_WRITE`,
		`PGPASSWORD=BSL_HUB_REDACTED_password_DO_NOT_WRITE`,
		`Заголовки.Вставить("Api-Key", "BSL_HUB_REDACTED_api_key_DO_NOT_WRITE")`,
	}
	for _, keep := range mustContain {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected %q in output:\n%s", keep, out)
		}
	}

	// Idempotency
	out2, findings2 := r.RedactBSL(out)
	if out2 != out || len(findings2) != 0 {
		t.Fatalf("not idempotent:\nfindings2=%+v\n%s", findings2, out2)
	}

	// Unquoted Markdown / hover / XML text through redactMCPContentText
	hoverMarkdown := "Метод обращается к https://api.telegram.org/bot987654321:XYZDefghIJKLmnopQRSTuvwxYZ12345678-/getMe и https://u:HoverPass@host/api?token=HoverTok"
	redHover, changed := r.redactMCPContentText(hoverMarkdown)
	if !changed || strings.Contains(redHover, "987654321:XYZ") || strings.Contains(redHover, "HoverPass") || strings.Contains(redHover, "HoverTok") {
		t.Fatalf("unquoted hover text leaked secret: %s", redHover)
	}
}

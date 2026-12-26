package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
)

const (
	codeRedactModeOn       = "on"
	codeRedactModeEnforced = "enforced"
	codeRedactModeOff      = "off"

	codeRedactMarkerPrefix = "BSL_HUB_REDACTED_"
	codeRedactMarkerSuffix = "_DO_NOT_WRITE"
)

func redactionMarker(kind string) string {
	return codeRedactMarkerPrefix + kind + codeRedactMarkerSuffix
}

type codeRedactorConfig struct {
	Mode              string
	ExtraSecretNames  []string `json:"extra_secret_names,omitempty"`
	ExtraRegex        []string `json:"extra_regex,omitempty"`
	AllowlistLiterals []string `json:"allowlist_literals,omitempty"`
}

type codeRedactor struct {
	mode             string
	extraNames       map[string]bool
	extraRegex       []*regexp.Regexp
	allowLiterals    map[string]bool
}

type redactFinding struct {
	Line int
	Kind string
}

var (
	// Tier 1 high-confidence secret signatures (safe across BSL, XML, JSON, templates).
	pemBlockPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	providerTokens  = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"token", regexp.MustCompile(`\bgh[po]_[A-Za-z0-9_]{20,}\b`)},
		{"token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
		{"token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{16,}\b`)},
		{"api_key", regexp.MustCompile(`\bsk-(?:proj-|ant-[A-Za-z0-9_\-]*-)?[A-Za-z0-9_\-]{20,}\b`)},
		{"api_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{12,}\b`)},
		{"api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
		{"token", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)},
	}
	telegramBotURLPattern   = regexp.MustCompile(`(?i)(/bot)(\d{6,12}:[A-Za-z0-9_\-]{35})([^A-Za-z0-9_\-]|$)`)
	telegramStandalonePat   = regexp.MustCompile(`(^|[^A-Za-z0-9_])(\d{8,10}:[A-Za-z0-9_\-]{35})([^A-Za-z0-9_\-]|$)`)
	urlPassPattern          = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@"'<>]+:)([^@\s/"'<>]+)(@)`)
	urlWithQueryPattern     = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s"'<>]+?\?[^\s"'<>#]+`)
	connStringPwdPattern    = regexp.MustCompile(`(?i)((?:^|[;\s,&])(?:Pwd|Password|Пароль)\s*=\s*)("[^"]*"|'[^']*'|[^;\s"'\r\n]+)`)
	cliEqPwdPattern         = regexp.MustCompile(`(?i)((?:^|[\s;&|])(?:--cluster-pwd|--infobase-pwd|--password|PGPASSWORD)\s*=\s*)("[^"]*"|'[^']*'|[^\s"'&|;\r\n]+)`)
	cliSpacePwdPattern      = regexp.MustCompile(`(?i)((?:^|[\s;&|])(?:--cluster-pwd|--infobase-pwd|--password)\s+)("[^"]*"|'[^']*'|[^\s"'&|;\-\r\n][^\s"'&|;\r\n]*)`)
	cli1CNPresentPattern    = regexp.MustCompile(`(?i)(?:^|\s)/N(?:\s|"|'|$)`)
	cli1CPQuotedPattern     = regexp.MustCompile(`(?i)((?:^|\s)/P)("[^"]*"|'[^']*')`)
	cli1CPSpacedPattern     = regexp.MustCompile(`(?i)((?:^|\s)/P\s+)("[^"]*"|'[^']*'|[^\s"'/\r\n]+)`)
	bearerHeaderPattern     = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/=]{12,})`)
	basicHeaderPattern      = regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{12,})`)
	urlSecretQueryParamKind = map[string]string{
		"token":        "token",
		"access_token": "token",
		"api_key":      "api_key",
		"apikey":       "api_key",
		"password":     "password",
	}
	constructorPasswordArgIndex = map[string]int{
		"httpсоединение": 3, "httpconnection": 3,
		"ftpсоединение": 3, "ftpconnection": 3,
		"wsопределения": 2, "wsdefinitions": 2,
		"записьzipфайла": 1, "zipfilewriter": 1,
		"чтениеzipфайла": 1, "zipfilereader": 1,
	}
	cyrillicWordPattern   = regexp.MustCompile(`[А-Яа-яЁё]{2,}`)
	queryLikePattern      = regexp.MustCompile(`(?i)\b(?:ВЫБРАТЬ|SELECT)\b[\s\S]*\b(?:ИЗ|FROM)\b`)
	placeholderExactSet   = map[string]bool{
		"***": true, "****": true, "*****": true, "...": true,
		"todo": true, "change_me": true, "changeme": true, "your_password": true,
		"password": true, "пароль": true, "secret": true, "token": true,
		"example": true, "placeholder": true,
	}
	uiExcludedIdentFragments = []string{
		"текстошибк", "сообщени", "заголовок", "подсказк", "имяреквизит", "имяполя",
		"полепарол", "описание", "label", "caption", "title", "hint", "prompt",
		"errmsg", "errortext", "message", "fieldname", "attrname",
	}
	nonSecretCallContexts = map[string]bool{
		"нстр": true, "nstr": true,
		"стршаблон": true, "strtemplate": true,
		"вызватьисключение": true, "raise": true,
		"сообщить": true, "message": true,
	}
)

func parseCodeRedactMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", codeRedactModeOn:
		return codeRedactModeOn, nil
	case codeRedactModeEnforced:
		return codeRedactModeEnforced, nil
	case codeRedactModeOff:
		return codeRedactModeOff, nil
	default:
		return "", fmt.Errorf("invalid BSL_CODE_REDACT_MODE %q (expected on, enforced, or off)", raw)
	}
}

func newDefaultCodeRedactor() *codeRedactor {
	return &codeRedactor{
		mode:          codeRedactModeOn,
		extraNames:    make(map[string]bool),
		allowLiterals: make(map[string]bool),
	}
}

func loadCodeRedactorFromEnv() (*codeRedactor, error) {
	mode, err := parseCodeRedactMode(os.Getenv("BSL_CODE_REDACT_MODE"))
	if err != nil {
		return nil, err
	}
	r := &codeRedactor{
		mode:          mode,
		extraNames:    make(map[string]bool),
		allowLiterals: make(map[string]bool),
	}
	rulesFile := strings.TrimSpace(os.Getenv("BSL_CODE_REDACT_RULES_FILE"))
	if rulesFile != "" {
		raw, err := os.ReadFile(rulesFile)
		if err != nil {
			return nil, fmt.Errorf("read BSL_CODE_REDACT_RULES_FILE: %w", err)
		}
		var cfg codeRedactorConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("parse BSL_CODE_REDACT_RULES_FILE: %w", err)
		}
		for _, n := range cfg.ExtraSecretNames {
			if s := strings.ToLower(strings.TrimSpace(n)); s != "" {
				r.extraNames[s] = true
			}
		}
		for _, lit := range cfg.AllowlistLiterals {
			r.allowLiterals[lit] = true
		}
		for _, pat := range cfg.ExtraRegex {
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, fmt.Errorf("compile extra_regex %q: %w", pat, err)
			}
			r.extraRegex = append(r.extraRegex, re)
		}
	}
	return r, nil
}

func (r *codeRedactor) active() bool {
	return r != nil && r.mode != codeRedactModeOff
}

func isAlreadyRedacted(s string) bool {
	return strings.Contains(s, codeRedactMarkerPrefix)
}

func looksLikeBase64Secret(tok string) bool {
	if len(tok) < 12 || isAlreadyRedacted(tok) {
		return false
	}
	hasDigitOrEq := false
	hasUpper := false
	hasLower := false
	for _, ch := range tok {
		switch {
		case ch >= '0' && ch <= '9' || ch == '=' || ch == '+' || ch == '/':
			hasDigitOrEq = true
		case ch >= 'A' && ch <= 'Z':
			hasUpper = true
		case ch >= 'a' && ch <= 'z':
			hasLower = true
		default:
			return false
		}
	}
	// Reject plain English words like "authentication" (all lowercase, no digits/symbols).
	return hasDigitOrEq || (hasUpper && hasLower)
}

// redactTier1Text redacts unconditional high-confidence secret patterns in arbitrary text
// (BSL string contents, XML values, JSON strings, comments). Preserves newline count 1-to-1.
func (r *codeRedactor) redactTier1Text(input string) (string, []string) {
	if input == "" || !r.active() {
		return input, nil
	}
	out := input
	var kinds []string
	record := func(k string) { kinds = append(kinds, k) }

	// 1. PEM private keys (preserve exact newline count!)
	if strings.Contains(out, "PRIVATE KEY-----") {
		out = pemBlockPattern.ReplaceAllStringFunc(out, func(m string) string {
			record("private_key")
			nl := strings.Count(m, "\n")
			if nl == 0 {
				return redactionMarker("private_key")
			}
			return redactionMarker("private_key") + strings.Repeat("\n", nl)
		})
	}

	// 2. Known provider tokens & JWT
	for _, pt := range providerTokens {
		if pt.re.MatchString(out) {
			out = pt.re.ReplaceAllStringFunc(out, func(m string) string {
				if isAlreadyRedacted(m) || r.allowLiterals[m] {
					return m
				}
				record(pt.kind)
				return redactionMarker(pt.kind)
			})
		}
	}

	// 2b. Telegram Bot API tokens (both /bot<id:token> inside URLs and standalone tokens)
	if strings.Contains(out, ":") {
		out = telegramBotURLPattern.ReplaceAllStringFunc(out, func(m string) string {
			sub := telegramBotURLPattern.FindStringSubmatch(m)
			if len(sub) != 4 || isAlreadyRedacted(sub[2]) || r.allowLiterals[sub[2]] {
				return m
			}
			record("token")
			return sub[1] + redactionMarker("token") + sub[3]
		})
		out = telegramStandalonePat.ReplaceAllStringFunc(out, func(m string) string {
			sub := telegramStandalonePat.FindStringSubmatch(m)
			if len(sub) != 4 || isAlreadyRedacted(sub[2]) || r.allowLiterals[sub[2]] {
				return m
			}
			record("token")
			return sub[1] + redactionMarker("token") + sub[3]
		})
	}

	// 3. URLs with embedded password: scheme://user:PASS@host
	if strings.Contains(out, "://") && strings.Contains(out, "@") {
		out = urlPassPattern.ReplaceAllStringFunc(out, func(m string) string {
			sub := urlPassPattern.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			pass := sub[2]
			if isAlreadyRedacted(pass) || r.isBenignPlaceholder(pass) || r.allowLiterals[pass] {
				return m
			}
			record("url_password")
			return sub[1] + redactionMarker("url_password") + sub[3]
		})
	}

	// 3b. Secret query parameters inside URLs: ?token=...&access_token=...&api_key=...&apikey=...&password=...
	if strings.Contains(out, "://") && strings.Contains(out, "?") {
		out = urlWithQueryPattern.ReplaceAllStringFunc(out, func(u string) string {
			base, query, ok := strings.Cut(u, "?")
			if !ok || query == "" {
				return u
			}
			parts := strings.Split(query, "&")
			changed := false
			for i, part := range parts {
				k, v, hasEq := strings.Cut(part, "=")
				if !hasEq || v == "" {
					continue
				}
				kind, isSecret := urlSecretQueryParamKind[strings.ToLower(k)]
				if !isSecret || isAlreadyRedacted(v) || r.isBenignPlaceholder(v) || r.allowLiterals[v] {
					continue
				}
				parts[i] = k + "=" + redactionMarker(kind)
				record(kind)
				changed = true
			}
			if !changed {
				return u
			}
			return base + "?" + strings.Join(parts, "&")
		})
	}

	// 4. Connection strings: Pwd=...; / Password=...; / Пароль=...;
	if connStringPwdPattern.MatchString(out) {
		out = connStringPwdPattern.ReplaceAllStringFunc(out, func(m string) string {
			sub := connStringPwdPattern.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			val := sub[2]
			quote := ""
			inner := val
			if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
				quote = val[:1]
				inner = val[1 : len(val)-1]
			}
			if inner == "" || isAlreadyRedacted(inner) || r.isBenignPlaceholder(inner) || r.allowLiterals[inner] {
				return m
			}
			record("conn_password")
			return sub[1] + quote + redactionMarker("conn_password") + quote
		})
	}

	// 4b. CLI passwords: --cluster-pwd=, --infobase-pwd=, --password=, PGPASSWORD=, and 1C /N ... /P ...
	redactQuotedOrBare := func(re *regexp.Regexp, kind string) {
		if !re.MatchString(out) {
			return
		}
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			sub := re.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			val := sub[2]
			quote := ""
			inner := val
			if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
				quote = val[:1]
				inner = val[1 : len(val)-1]
			}
			if inner == "" || isAlreadyRedacted(inner) || r.isBenignPlaceholder(inner) || r.allowLiterals[inner] {
				return m
			}
			record(kind)
			return sub[1] + quote + redactionMarker(kind) + quote
		})
	}
	redactQuotedOrBare(cliEqPwdPattern, "password")
	redactQuotedOrBare(cliSpacePwdPattern, "password")
	if cli1CNPresentPattern.MatchString(out) {
		redactQuotedOrBare(cli1CPQuotedPattern, "password")
		redactQuotedOrBare(cli1CPSpacedPattern, "password")
	}

	// 5. Authorization headers in strings: Bearer <token> / Basic <base64>
	if bearerHeaderPattern.MatchString(out) {
		out = bearerHeaderPattern.ReplaceAllStringFunc(out, func(m string) string {
			sub := bearerHeaderPattern.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			tok := sub[2]
			if isAlreadyRedacted(tok) || r.isBenignPlaceholder(tok) || r.allowLiterals[tok] {
				return m
			}
			record("auth_header")
			return sub[1] + redactionMarker("auth_header")
		})
	}
	if basicHeaderPattern.MatchString(out) {
		out = basicHeaderPattern.ReplaceAllStringFunc(out, func(m string) string {
			sub := basicHeaderPattern.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			tok := sub[2]
			if !looksLikeBase64Secret(tok) || r.allowLiterals[tok] {
				return m
			}
			record("auth_header")
			return sub[1] + redactionMarker("auth_header")
		})
	}

	// 6. Optional user-defined extra regex rules
	for _, re := range r.extraRegex {
		if re.MatchString(out) {
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				if isAlreadyRedacted(m) || r.allowLiterals[m] {
					return m
				}
				record("secret")
				return redactionMarker("secret")
			})
		}
	}

	return out, kinds
}

func (r *codeRedactor) isSecretIdentName(name string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return "", false
	}
	if r != nil && r.extraNames[low] {
		return "secret", true
	}
	for _, excl := range uiExcludedIdentFragments {
		if strings.Contains(low, excl) {
			return "", false
		}
	}
	// Never trigger on bare "ключ"/"key" (ubiquitous in 1C maps/tables).
	if low == "ключ" || low == "key" {
		return "", false
	}

	switch {
	case low == "пароль" || low == "password" || low == "passwd" || low == "pwd" || low == "пинкод" ||
		strings.HasPrefix(low, "пароль") || strings.HasSuffix(low, "пароль") ||
		strings.HasPrefix(low, "password") || strings.HasSuffix(low, "password") ||
		strings.HasSuffix(low, "_pwd") || strings.HasSuffix(low, "_pass"):
		return "password", true
	case low == "токен" || low == "token" ||
		strings.HasPrefix(low, "токен") || strings.HasSuffix(low, "токен") ||
		strings.HasPrefix(low, "token") || strings.HasSuffix(low, "token"):
		return "token", true
	case low == "секрет" || low == "secret" ||
		strings.HasPrefix(low, "секрет") || strings.HasSuffix(low, "секрет") ||
		strings.HasPrefix(low, "secret") || strings.HasSuffix(low, "secret"):
		return "secret", true
	case low == "ключapi" || low == "apiключ" || low == "апиключ" ||
		low == "apikey" || low == "api_key" || low == "api-key" ||
		low == "accesskey" || low == "access_key" ||
		low == "privatekey" || low == "private_key" || low == "приватныйключ" ||
		low == "ключшифрования" ||
		low == "authkey" || low == "auth_key" || low == "x-api-key" || low == "authorization" ||
		low == "ключдоступа" || low == "секретныйключ":
		return "api_key", true
	}
	return "", false
}

func (r *codeRedactor) isBenignPlaceholder(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isAlreadyRedacted(trimmed) {
		return true
	}
	if r != nil && r.allowLiterals[raw] {
		return true
	}
	low := strings.ToLower(trimmed)
	if placeholderExactSet[low] {
		return true
	}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		(strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "%") && len(trimmed) <= 4) ||
		(strings.HasPrefix(trimmed, "&") && !strings.ContainsAny(trimmed, " \t")) {
		return true
	}
	if queryLikePattern.MatchString(trimmed) {
		return true
	}
	// Natural Russian UI phrase (3+ Cyrillic words separated by spaces) is not a password.
	if strings.Contains(trimmed, " ") && len(cyrillicWordPattern.FindAllString(trimmed, -1)) >= 3 {
		return true
	}
	return false
}

// --- Lightweight BSL Lexer for Tier 2 Contextual Redaction ---

type bslTokKind int

const (
	tokIdent bslTokKind = iota
	tokString
	tokPunct
	tokComment
	tokOther
)

type bslToken struct {
	kind    bslTokKind
	start   int // byte offset in source
	end     int // exclusive byte offset in source
	line    int // 1-based starting line
	endLine int // 1-based ending line
	raw     string
}

func lexBSL(src string) []bslToken {
	var toks []bslToken
	n := len(src)
	i := 0
	line := 1

	for i < n {
		b := src[i]
		if b == '\n' {
			line++
			i++
			continue
		}
		if b == ' ' || b == '\t' || b == '\r' {
			i++
			continue
		}
		// Comment: // ... until \n
		if b == '/' && i+1 < n && src[i+1] == '/' {
			start := i
			startLine := line
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			toks = append(toks, bslToken{kind: tokComment, start: start, end: i, line: startLine, endLine: startLine, raw: src[start:i]})
			continue
		}
		// String literal (single-line or multiline with | continuations, allowing comments/blank lines between | lines)
		if b == '"' {
			start := i
			startLine := line
			i++
			for i < n {
				if src[i] == '"' {
					if i+1 < n && src[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				if src[i] == '\n' {
					line++
					i++
					// Advance across optional blank lines / comments to next '|' continuation if present.
					for i < n {
						saveI := i
						for i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r') {
							i++
						}
						if i < n && src[i] == '\n' {
							line++
							i++
							continue
						}
						if i+1 < n && src[i] == '/' && src[i+1] == '/' {
							for i < n && src[i] != '\n' {
								i++
							}
							continue
						}
						if i < n && src[i] == '|' {
							i++
							break
						}
						// Malformed unclosed string -> bail cleanly at line boundary.
						i = saveI
						goto doneStr
					}
					continue
				}
				i++
			}
		doneStr:
			toks = append(toks, bslToken{kind: tokString, start: start, end: i, line: startLine, endLine: line, raw: src[start:i]})
			continue
		}
		// Preprocessor/annotation line starting with '#' or '&': treat token as other so it doesn't confuse assignments.
		if b == '#' || b == '&' {
			start := i
			startLine := line
			i++
			for i < n {
				r, sz := utf8DecodeRuneAt(src, i)
				if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
					break
				}
				i += sz
			}
			toks = append(toks, bslToken{kind: tokOther, start: start, end: i, line: startLine, endLine: startLine, raw: src[start:i]})
			continue
		}
		// Identifier (Unicode letters + digits + _)
		r, sz := utf8DecodeRuneAt(src, i)
		if unicode.IsLetter(r) || r == '_' {
			start := i
			startLine := line
			i += sz
			for i < n {
				nr, nsz := utf8DecodeRuneAt(src, i)
				if !unicode.IsLetter(nr) && !unicode.IsDigit(nr) && nr != '_' {
					break
				}
				i += nsz
			}
			toks = append(toks, bslToken{kind: tokIdent, start: start, end: i, line: startLine, endLine: startLine, raw: src[start:i]})
			continue
		}
		// Punctuation of interest
		if strings.IndexByte("=(),.[];", b) >= 0 {
			toks = append(toks, bslToken{kind: tokPunct, start: i, end: i + 1, line: line, endLine: line, raw: src[i : i+1]})
			i++
			continue
		}
		// Numbers / other single char
		toks = append(toks, bslToken{kind: tokOther, start: i, end: i + sz, line: line, endLine: line, raw: src[i : i+sz]})
		i += sz
	}
	return toks
}

func utf8DecodeRuneAt(s string, i int) (rune, int) {
	for _, r := range s[i:] {
		return r, len(string(r))
	}
	return 0, 1
}

// decodeBSLString extracts the logical text of a single- or multi-line BSL string literal.
func decodeBSLString(raw string) string {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return raw
	}
	inner := raw[1 : len(raw)-1]
	if !strings.Contains(inner, "\n") {
		return strings.ReplaceAll(inner, `""`, `"`)
	}
	lines := strings.Split(inner, "\n")
	var out []string
	for idx, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if idx == 0 {
			out = append(out, strings.ReplaceAll(ln, `""`, `"`))
			continue
		}
		trimmed := strings.TrimLeft(ln, " \t")
		if strings.HasPrefix(trimmed, "|") {
			out = append(out, strings.ReplaceAll(trimmed[1:], `""`, `"`))
		}
	}
	return strings.Join(out, "\n")
}

// encodeBSLStringReplacement builds a valid BSL string literal preserving the exact line count of raw.
func encodeBSLStringReplacement(raw, replacementInner string) string {
	escaped := strings.ReplaceAll(replacementInner, `"`, `""`)
	nlCount := strings.Count(raw, "\n")
	if nlCount == 0 {
		return `"` + escaped + `"`
	}
	// Preserve exact newline count with valid BSL '|' continuations so AST line numbers never drift.
	var b strings.Builder
	b.WriteByte('"')
	b.WriteString(strings.ReplaceAll(escaped, "\n", " "))
	for i := 0; i < nlCount; i++ {
		b.WriteString("\n|")
	}
	b.WriteByte('"')
	return b.String()
}

type textEdit struct {
	start int
	end   int
	repl  string
	line  int
	kind  string
}

// RedactBSL sanitizes hardcoded secrets in BSL code while preserving valid syntax and 1:1 line count.
func (r *codeRedactor) RedactBSL(src string) (string, []redactFinding) {
	if !r.active() || src == "" {
		return src, nil
	}
	toks := lexBSL(src)
	if len(toks) == 0 {
		return src, nil
	}

	// Collect inline line directives: // bsl-secret:ignore and // bsl-secret:redact
	ignoreLines := make(map[int]bool)
	forceLines := make(map[int]bool)
	codeToks := make([]bslToken, 0, len(toks))
	var comments []bslToken
	for _, tk := range toks {
		if tk.kind == tokComment {
			low := strings.ToLower(tk.raw)
			if strings.Contains(low, "bsl-secret:ignore") {
				ignoreLines[tk.line] = true
			}
			if strings.Contains(low, "bsl-secret:redact") {
				forceLines[tk.line] = true
			}
			comments = append(comments, tk)
			continue
		}
		codeToks = append(codeToks, tk)
	}

	// Track which string tokens are marked for full Tier-2 replacement (token index -> kind).
	markedStrings := make(map[int]string)
	markStr := func(tokIdx int, kind string) {
		if tokIdx < 0 || tokIdx >= len(codeToks) || codeToks[tokIdx].kind != tokString {
			return
		}
		if ignoreLines[codeToks[tokIdx].line] {
			return
		}
		if _, exists := markedStrings[tokIdx]; !exists {
			markedStrings[tokIdx] = kind
		}
	}

	// Identify non-secret call contexts: НСтр(...), СтрШаблон(...), ВызватьИсключение(...), Сообщить(...)
	inBenignCall := make([]bool, len(codeToks))
	for i := 0; i < len(codeToks); i++ {
		if codeToks[i].kind == tokIdent && nonSecretCallContexts[strings.ToLower(codeToks[i].raw)] &&
			i+1 < len(codeToks) && codeToks[i+1].raw == "(" {
			depth := 0
			for j := i + 1; j < len(codeToks); j++ {
				if codeToks[j].raw == "(" {
					depth++
				} else if codeToks[j].raw == ")" {
					depth--
					if depth == 0 {
						break
					}
				} else if depth > 0 {
					inBenignCall[j] = true
				}
			}
		}
	}

	// Scan code tokens for Tier-2 contextual patterns.
	for i := 0; i < len(codeToks); i++ {
		tk := codeToks[i]

		// Force directive on this line: redact any non-empty string literal on forceLines.
		if tk.kind == tokString && forceLines[tk.line] {
			markStr(i, "secret")
			continue
		}

		// Pattern 1: <Ident> = "<literal>" (covers both Var = "..." and Obj.Prop = "...")
		if tk.kind == tokIdent && i+2 < len(codeToks) && codeToks[i+1].raw == "=" && codeToks[i+2].kind == tokString {
			if kind, ok := r.isSecretIdentName(tk.raw); ok && !inBenignCall[i+2] {
				markStr(i+2, kind)
			}
		}

		// Pattern 2: ["<secret_key>"] = "<literal>"
		if tk.raw == "[" && i+4 < len(codeToks) && codeToks[i+1].kind == tokString &&
			codeToks[i+2].raw == "]" && codeToks[i+3].raw == "=" && codeToks[i+4].kind == tokString {
			key := decodeBSLString(codeToks[i+1].raw)
			if kind, ok := r.isSecretIdentName(key); ok && !inBenignCall[i+4] {
				markStr(i+4, kind)
			}
		}

		// Pattern 3: .Вставить("<secret_key>", "<literal>") / .Insert(...)
		if tk.kind == tokIdent && (strings.EqualFold(tk.raw, "Вставить") || strings.EqualFold(tk.raw, "Insert")) &&
			i+1 < len(codeToks) && codeToks[i+1].raw == "(" {
			args := splitCallArgTokenRanges(codeToks, i+1)
			if len(args) >= 2 {
				kIdx := singleStringArgToken(codeToks, args[0])
				vIdx := singleStringArgToken(codeToks, args[1])
				if kIdx >= 0 && vIdx >= 0 && !inBenignCall[vIdx] {
					key := decodeBSLString(codeToks[kIdx].raw)
					if kind, ok := r.isSecretIdentName(key); ok {
						markStr(vIdx, kind)
					}
				}
			}
		}

		// Pattern 4: Новый <Type>(...) / New <Type>(...)
		if tk.kind == tokIdent && (strings.EqualFold(tk.raw, "Новый") || strings.EqualFold(tk.raw, "New")) &&
			i+2 < len(codeToks) && codeToks[i+1].kind == tokIdent && codeToks[i+2].raw == "(" {
			typeName := strings.ToLower(codeToks[i+1].raw)
			args := splitCallArgTokenRanges(codeToks, i+2)
			if pwdIdx, ok := constructorPasswordArgIndex[typeName]; ok {
				if len(args) > pwdIdx {
					if vIdx := singleStringArgToken(codeToks, args[pwdIdx]); vIdx >= 0 {
						markStr(vIdx, "password")
					}
				}
			} else if typeName == "структура" || typeName == "structure" {
				// Arg 0 is comma-separated keys string; arg k+1 corresponds to key k.
				if len(args) >= 2 {
					if kIdx := singleStringArgToken(codeToks, args[0]); kIdx >= 0 {
						keys := strings.Split(decodeBSLString(codeToks[kIdx].raw), ",")
						for ki, keyName := range keys {
							argPos := ki + 1
							if argPos >= len(args) {
								break
							}
							if kind, ok := r.isSecretIdentName(keyName); ok {
								if vIdx := singleStringArgToken(codeToks, args[argPos]); vIdx >= 0 {
									markStr(vIdx, kind)
								}
							}
						}
					}
				}
			}
		}

		// Pattern 5: BSP ЗаписатьДанныеВБезопасноеХранилище(Владелец, Значение, Ключ)
		if tk.kind == tokIdent && strings.EqualFold(tk.raw, "ЗаписатьДанныеВБезопасноеХранилище") &&
			i+1 < len(codeToks) && codeToks[i+1].raw == "(" {
			args := splitCallArgTokenRanges(codeToks, i+1)
			if len(args) >= 2 {
				if vIdx := singleStringArgToken(codeToks, args[1]); vIdx >= 0 {
					markStr(vIdx, "secret")
				}
			}
		}
	}

	var edits []textEdit

	// Apply Tier 2 + Tier 1 to string literal tokens.
	for i, tk := range codeToks {
		if tk.kind != tokString || ignoreLines[tk.line] {
			continue
		}
		decoded := decodeBSLString(tk.raw)
		if decoded == "" || isAlreadyRedacted(decoded) {
			continue
		}

		// Tier 2 full replacement (unless benign placeholder and not force-redacted)
		if kind, marked := markedStrings[i]; marked {
			if forceLines[tk.line] || !r.isBenignPlaceholder(decoded) {
				repl := encodeBSLStringReplacement(tk.raw, redactionMarker(kind))
				edits = append(edits, textEdit{start: tk.start, end: tk.end, repl: repl, line: tk.line, kind: kind})
				continue
			}
		}

		// Tier 1 partial/signature redaction inside any string literal (URLs, Pwd=, PEM, tokens, Bearer/Basic)
		redactedInner, kinds := r.redactTier1Text(decoded)
		if len(kinds) > 0 && redactedInner != decoded {
			repl := encodeBSLStringReplacement(tk.raw, redactedInner)
			edits = append(edits, textEdit{start: tk.start, end: tk.end, repl: repl, line: tk.line, kind: kinds[0]})
		}
	}

	// Weak commented-out code mode on comments: Tier 1 OR explicit commented assignment/constructor.
	for _, c := range comments {
		if ignoreLines[c.line] {
			continue
		}
		body := strings.TrimPrefix(c.raw, "//")
		trimmed := strings.TrimSpace(body)
		if trimmed == "" || isAlreadyRedacted(trimmed) {
			continue
		}
		if red, kinds := r.redactCommentedCode(body); len(kinds) > 0 && red != body {
			edits = append(edits, textEdit{start: c.start, end: c.end, repl: "//" + red, line: c.line, kind: kinds[0]})
		}
	}

	if len(edits) == 0 {
		return src, nil
	}
	return applyTextEdits(src, edits)
}

func (r *codeRedactor) redactCommentedCode(commentBody string) (string, []string) {
	// 1. Tier 1 signatures in comment (URL pass, Pwd=, provider tokens, Bearer)
	out, kinds := r.redactTier1Text(commentBody)
	if len(kinds) > 0 {
		return out, kinds
	}
	// 2. Simple explicit commented-out BSL code: <secret_ident> = "<literal>" or Новый HTTP/FTP/WS(...)
	if !strings.Contains(commentBody, `"`) {
		return commentBody, nil
	}
	subToks := lexBSL(commentBody)
	var edits []textEdit
	for i := 0; i < len(subToks); i++ {
		tk := subToks[i]
		if tk.kind == tokIdent && i+2 < len(subToks) && subToks[i+1].raw == "=" && subToks[i+2].kind == tokString {
			if kind, ok := r.isSecretIdentName(tk.raw); ok {
				decoded := decodeBSLString(subToks[i+2].raw)
				if !r.isBenignPlaceholder(decoded) {
					edits = append(edits, textEdit{
						start: subToks[i+2].start, end: subToks[i+2].end,
						repl: encodeBSLStringReplacement(subToks[i+2].raw, redactionMarker(kind)),
						line: 1, kind: kind,
					})
				}
			}
		}
		if tk.kind == tokIdent && (strings.EqualFold(tk.raw, "Новый") || strings.EqualFold(tk.raw, "New")) &&
			i+2 < len(subToks) && subToks[i+1].kind == tokIdent && subToks[i+2].raw == "(" {
			tn := strings.ToLower(subToks[i+1].raw)
			if pwdIdx, ok := constructorPasswordArgIndex[tn]; ok {
				args := splitCallArgTokenRanges(subToks, i+2)
				if len(args) > pwdIdx {
					if targetIdx := singleStringArgToken(subToks, args[pwdIdx]); targetIdx >= 0 {
						decoded := decodeBSLString(subToks[targetIdx].raw)
						if !r.isBenignPlaceholder(decoded) {
							edits = append(edits, textEdit{
								start: subToks[targetIdx].start, end: subToks[targetIdx].end,
								repl: encodeBSLStringReplacement(subToks[targetIdx].raw, redactionMarker("password")),
								line: 1, kind: "password",
							})
						}
					}
				}
			}
		}
	}
	if len(edits) == 0 {
		return commentBody, nil
	}
	res, findings := applyTextEdits(commentBody, edits)
	var outKinds []string
	for _, f := range findings {
		outKinds = append(outKinds, f.Kind)
	}
	return res, outKinds
}

type tokRange struct {
	start int
	end   int
}

func splitCallArgTokenRanges(toks []bslToken, openParenIdx int) []tokRange {
	if openParenIdx >= len(toks) || toks[openParenIdx].raw != "(" {
		return nil
	}
	var ranges []tokRange
	depth := 0
	argStart := openParenIdx + 1
	for i := openParenIdx; i < len(toks); i++ {
		raw := toks[i].raw
		if raw == "(" {
			depth++
			continue
		}
		if raw == ")" {
			depth--
			if depth == 0 {
				if i >= argStart {
					ranges = append(ranges, tokRange{start: argStart, end: i})
				}
				return ranges
			}
			continue
		}
		if raw == "," && depth == 1 {
			ranges = append(ranges, tokRange{start: argStart, end: i})
			argStart = i + 1
		}
	}
	return ranges
}

func singleStringArgToken(toks []bslToken, rg tokRange) int {
	if rg.end-rg.start == 1 && toks[rg.start].kind == tokString {
		return rg.start
	}
	return -1
}

func applyTextEdits(src string, edits []textEdit) (string, []redactFinding) {
	// Sort edits by start offset (edits from lexBSL are non-overlapping; defensive sort & guard).
	for i := 1; i < len(edits); i++ {
		for j := i; j > 0 && edits[j].start < edits[j-1].start; j-- {
			edits[j], edits[j-1] = edits[j-1], edits[j]
		}
	}
	var b strings.Builder
	b.Grow(len(src) + 64)
	pos := 0
	var findings []redactFinding
	for _, e := range edits {
		if e.start < pos || e.end > len(src) {
			continue
		}
		b.WriteString(src[pos:e.start])
		b.WriteString(e.repl)
		pos = e.end
		findings = append(findings, redactFinding{Line: e.line, Kind: e.kind})
	}
	b.WriteString(src[pos:])
	return b.String(), findings
}

package main

import "encoding/json"

const (
	dataRelayLocalRoute  = "/local/v1/data-relay"
	dataSourcesLocalAPI  = "/local/v1/data-sources"
	dataRelaySyncSubpath = "/v1/data-relay"

	dataToolList  = "bsl_data_list"
	dataToolInfo  = "bsl_data_info"
	dataToolQuery = "bsl_data_query"

	dataDefaultMaxRows   = 100
	dataHardMaxRows      = 1000
	dataDefaultMaxBytes  = 1 << 20 // 1 MiB
	dataHardMaxBytes     = 4 << 20 // 4 MiB
	dataDefaultT1Seconds = 60
	dataDefaultT2Seconds = 300
	dataQuarantineSec    = 60
)

type dataSourceInfo struct {
	ID                string   `json:"data_source_id"`
	Name              string   `json:"name"`
	Kind              string   `json:"kind"`      // "file" | "server" | "external"
	Transport         string   `json:"transport"` // "relay" | "direct"
	Repositories      []string `json:"repositories,omitempty"`
	State             string   `json:"state"` // "ready" | "stopped" | "starting" | "maintenance" | "busy" | "unavailable" | "blocked" | "failed" | "offline"
	InfobaseID        string   `json:"infobase_id,omitempty"`
	PlatformVersion   string   `json:"platform_version,omitempty"`
	ConfigName        string   `json:"config_name,omitempty"`
	ConfigVersion     string   `json:"config_version,omitempty"`
	ExtensionVersion  string   `json:"extension_version,omitempty"`
	ProtocolVersion   int      `json:"protocol_version,omitempty"`
	PrivacyMode       string   `json:"privacy_mode,omitempty"`
	PrivacyEnforced   bool     `json:"privacy_enforced,omitempty"`
	MaskColumns       []string `json:"mask_columns,omitempty"`
	RetryAfterSeconds int      `json:"retry_after_seconds,omitempty"`
	LastError         string   `json:"last_error,omitempty"`
}

type dataQueryInput struct {
	DataSourceID    string         `json:"data_source_id"`
	Text            string         `json:"text"`
	Params          map[string]any `json:"params,omitempty"`
	MaxRows         int            `json:"max_rows,omitempty"`
	MaxBytes        int            `json:"max_bytes,omitempty"`
	TimeoutSeconds  int            `json:"timeout_seconds,omitempty"`
	ProtocolVersion int            `json:"protocol_version,omitempty"`
}

type dataInfoInput struct {
	DataSourceID string `json:"data_source_id"`
}

type dataRelayFrame struct {
	Type              string           `json:"type"` // register | state | heartbeat | execute | accepted | result | cancel | drain
	ClientID          string           `json:"client_id,omitempty"`
	Generation        int64            `json:"generation,omitempty"`
	RequestID         string           `json:"request_id,omitempty"`
	DataSourceID      string           `json:"data_source_id,omitempty"`
	Operation         string           `json:"operation,omitempty"` // "ping" | "query"
	DeadlineMs        int64            `json:"deadline_ms,omitempty"`
	Query             *dataQueryInput  `json:"query,omitempty"`
	Sources           []dataSourceInfo `json:"sources,omitempty"`
	OK                bool             `json:"ok,omitempty"`
	StatusCode        int              `json:"status_code,omitempty"`
	Payload           json.RawMessage  `json:"payload,omitempty"`
	ErrorCode         string           `json:"error_code,omitempty"`
	Error             string           `json:"error,omitempty"`
	RetryAfterSeconds int              `json:"retry_after_seconds,omitempty"`
}

type dataCallResult struct {
	OK                bool            `json:"ok"`
	StatusCode        int             `json:"status_code,omitempty"`
	DataSourceID      string          `json:"data_source_id,omitempty"`
	Payload           json.RawMessage `json:"payload,omitempty"`
	ErrorCode         string          `json:"error_code,omitempty"`
	Error             string          `json:"error,omitempty"`
	RetryAfterSeconds int             `json:"retry_after_seconds,omitempty"`
	AutomaticRetry    bool            `json:"automatic_retry"`
}

type directDataSourceConfig struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	URL            string   `json:"url"`
	Username       string   `json:"username"`
	Password       string   `json:"password,omitempty"`
	PasswordFile   string   `json:"password_file,omitempty"`
	Repositories   []string `json:"repositories,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	ExpectedIBID   string   `json:"expected_infobase_id,omitempty"`
	PrivacyMode    string   `json:"privacy_mode,omitempty"`
	MaskColumns    []string `json:"mask_columns,omitempty"`
}

// Management API DTOs (/sync/v1/data-sources) — owner-scoped only, never exposed via MCP.

type dataSourceManageItem struct {
	ID                string   `json:"data_source_id"`
	Name              string   `json:"name"`
	Kind              string   `json:"kind"`      // "file" | "server" | "external"
	Transport         string   `json:"transport"` // "relay" | "direct"
	URL               string   `json:"url,omitempty"`
	Username          string   `json:"username,omitempty"`
	HasPassword       bool     `json:"has_password,omitempty"`
	ReadOnly          bool     `json:"readonly,omitempty"`
	Paused            bool     `json:"paused,omitempty"`
	Repositories      []string `json:"repositories,omitempty"`
	TimeoutSeconds    int      `json:"timeout_seconds,omitempty"`
	PrivacyMode       string   `json:"privacy_mode,omitempty"`
	PrivacyEnforced   bool     `json:"privacy_enforced,omitempty"`
	MaskColumns       []string `json:"mask_columns,omitempty"`
	State             string   `json:"state"`
	InfobaseID        string   `json:"infobase_id,omitempty"`
	PlatformVersion   string   `json:"platform_version,omitempty"`
	ConfigName        string   `json:"config_name,omitempty"`
	ConfigVersion     string   `json:"config_version,omitempty"`
	ExtensionVersion  string   `json:"extension_version,omitempty"`
	ProtocolVersion   int      `json:"protocol_version,omitempty"`
	RetryAfterSeconds int      `json:"retry_after_seconds,omitempty"`
	LastError         string   `json:"last_error,omitempty"`
}

type directSourcePutRequest struct {
	Create         bool     `json:"create"`
	Name           string   `json:"name"`
	URL            string   `json:"url"`
	Username       string   `json:"username"`
	Password       string   `json:"password,omitempty"`
	Repositories   []string `json:"repositories,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Paused         bool     `json:"paused,omitempty"`
	Reset          bool     `json:"reset,omitempty"`
	PrivacyMode    string   `json:"privacy_mode,omitempty"`
	MaskColumns    []string `json:"mask_columns,omitempty"`
}

type directSourceTestRequest struct {
	ID       string `json:"id,omitempty"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
}

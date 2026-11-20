package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestSyncOAuthDiscoveryAtResourceURL(t *testing.T) {
	const resource = "https://hub.example.test/sync"
	const issuer = "https://hub.example.test/bsl/auth/orgs/bsl"
	const clientID = "public-native-client"
	t.Setenv("SYNC_CLIENT_ID", clientID)
	t.Setenv("SYNC_RESOURCE", resource)
	t.Setenv("SYNC_STATE_ROOT", t.TempDir())
	t.Setenv("JWKS", issuer+"/.well-known/jwks")
	t.Setenv("USERINFO", issuer+"/userinfo")
	mux := http.NewServeMux()
	api, err := registerSync(t.Context(), mux, &workspaces{}, &directory{}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { api.store.state.Close() })
	want := map[string]any{
		"resource": resource, "authorization_servers": []any{issuer}, "scopes_supported": []any{syncScope},
		"bearer_methods_supported": []any{"header"}, "client_id": clientID,
	}
	for _, urlPath := range []string{"/sync", "/.well-known/oauth-protected-resource/sync"} {
		resp := httptest.NewRecorder()
		mux.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, urlPath, nil))
		got := map[string]any{}
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: HTTP %d, %s", urlPath, resp.Code, resp.Body.String())
		}
	}
}

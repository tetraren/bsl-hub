package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var hubVersion = "0.4.17"

func env(key string) string {
	value := os.Getenv(key)
	if value == "" {
		log.Fatal("missing ", key)
	}
	return value
}

func main() {
	if os.Getenv("BSL_HUB_LOCAL") == "1" {
		serveLocalHub()
		return
	}
	resource, issuer := env("RESOURCE"), env("ISSUER")
	base, err := url.Parse(resource)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.Path == "" {
		log.Fatal("invalid resource")
	}
	stop, done := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer done()
	rootPath := env("WORKSPACE_ROOT")
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		log.Fatal("workspace root unavailable")
	}
	defer root.Close()
	store := &workspaces{path: rootPath, root: root}
	credentials := os.Getenv("DIRECTORY_CREDENTIALS")
	if credentials == "" {
		credentials = "/run/bsl-directory.json"
	}
	raw, err := os.ReadFile(credentials)
	var secrets directorySecrets
	if err != nil || json.Unmarshal(raw, &secrets) != nil || secrets.ClientID == "" ||
		len(secrets.ClientSecret) < 32 || len(secrets.WebhookSecret) < 32 {
		log.Fatal("invalid directory credential")
	}

	auth := newGuard(stop, resource, issuer, base, organization, requiredScope)
	bsl := &analyzer{
		endpoint: env("BSL_ENDPOINT"), exclusive: make(chan struct{}, 1),
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: auth.client.CheckRedirect},
	}
	bsl.managed, err = configureManagedAnalyzer(bsl.endpoint, bsl.client)
	if err != nil {
		log.Fatal(err)
	}
	directory := &directory{
		api: env("CASDOOR_DIRECTORY_API"), secrets: secrets, client: auth.client, workspaces: store,
		analyzer: bsl, wakeup: make(chan struct{}, 1),
	}
	mux := http.NewServeMux()
	syncAPI, err := registerSync(stop, mux, store, directory, issuer)
	if err != nil {
		log.Fatal(err)
	}
	if bsl.managed != nil && syncAPI == nil {
		log.Fatal("managed analyzer requires Sync state")
	}
	tools := &toolsForWorkspace{auth: auth, directory: directory, store: store, analysis: bsl}
	indexStopped := make(chan struct{})
	data := newDataHub()
	if err := data.initPrivacyFromEnv(os.Getenv("SYNC_STATE_ROOT")); err != nil {
		log.Fatal(err)
	}
	if err := data.configureDirectAllowlist(os.Getenv("BSL_DATA_DIRECT_ALLOW_ORIGINS")); err != nil {
		log.Fatal(err)
	}
	if err := data.loadDirectFromEnv(); err != nil {
		log.Fatal(err)
	}
	if err := data.initUserDirectStore(os.Getenv("SYNC_STATE_ROOT"), os.Getenv("BSL_DATA_KEY_FILE")); err != nil {
		log.Fatal(err)
	}
	if syncAPI != nil {
		syncAPI.data = data
		defer syncAPI.store.state.Close()
		tools.index = syncAPI.index
		bsl.budget = syncAPI.index.budget
		go func() {
			defer close(indexStopped)
			syncAPI.index.run(stop)
		}()
	} else {
		close(indexStopped)
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "BSL Sync Hub", Version: hubVersion}, nil)
	annotation := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "list_projects", Description: "List your BSL projects with relative paths to BSL modules and XML metadata. The per-project file list is bounded.", Annotations: annotation,
	}, tools.list)
	mcp.AddTool(srv, &mcp.Tool{
		Name: "document_symbols", Description: "Read the named BSL module's symbols and their zero-based ranges.", Annotations: annotation,
	}, tools.symbols)

	exposeMetadata(mux, base, issuer, requiredScope)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("POST /internal/casdoor/webhook", directory.webhook)
	endpoint := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, MaxRequestBodyBytes: 65536,
	})
	if err := registerAnalyzerRoutes(stop, mux, base, issuer, auth, bsl.endpoint, endpoint, syncAPI); err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("HUB_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{
		Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768,
	}
	workerStopped := make(chan struct{})
	go func() {
		defer close(workerStopped)
		directory.run(stop)
	}()
	go func() {
		<-stop.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	<-workerStopped
	<-indexStopped
}

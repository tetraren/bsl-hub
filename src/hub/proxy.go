package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

const investOrg = "investbots"
const investScope = "investbots:use"

func serveProxy(ctx context.Context, resource *url.URL, issuer, upstreamAddress string) {
	upstream, err := url.Parse(upstreamAddress)
	if err != nil || upstream.Scheme != "http" || upstream.Host != "127.0.0.1:8082" ||
		upstream.Path != "/mcp" || upstream.RawQuery != "" || upstream.Fragment != "" || upstream.User != nil || resource.Path != "/mcp" {
		log.Fatal("expected the InvestBots loopback MCP upstream")
	}
	listen := env("MCP_LISTEN")
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		log.Fatal("InvestBots OAuth gateway must listen on loopback")
	}
	auth := newGuard(ctx, resource.String(), issuer, resource, investOrg, investScope)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = upstream.Scheme
			request.Out.URL.Host = upstream.Host
			request.Out.URL.Path = upstream.Path
			request.Out.URL.RawPath = ""
			request.Out.URL.RawQuery = ""
			request.Out.Host = upstream.Host
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("Cookie")
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			ResponseHeaderTimeout: 200 * time.Second, IdleConnTimeout: 45 * time.Second,
			MaxIdleConnsPerHost: 8,
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "InvestBots MCP unavailable", http.StatusBadGateway)
		},
	}
	mux := http.NewServeMux()
	exposeMetadata(mux, resource, issuer, investScope)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.Handle(resource.Path, auth.authorize(http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(proxy, 1<<20))))

	server := &http.Server{
		Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 205 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"preflight/internal/api"
	"preflight/internal/checks"
	"preflight/internal/dnsx"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := env("ADDR", "127.0.0.1:8090")
	baseURL := env("BASE_URL", "http://127.0.0.1:8090")
	checkTLS := true
	if v := os.Getenv("CHECK_TLS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			checkTLS = b
		}
	}

	checker := checks.New(dnsx.NewSystem())
	checker.CheckTLS = checkTLS
	srv := api.New(baseURL, checker)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("preflight %s listening on %s (base %s, tls=%v)", api.Version, addr, baseURL, checkTLS)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Print("stopped")
}

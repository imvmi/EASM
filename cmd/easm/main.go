package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"easm/internal/api"
	"easm/internal/scanner"
	"easm/internal/store"
	"easm/internal/worker"
)

func env(k, d string) string {
	if s := os.Getenv(k); s != "" {
		return s
	}
	return d
}
func run() error {
	mode := flag.String("mode", "server", "server, worker or migrate")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	db, e := store.Open(ctx, env("DATABASE_URL", "postgres://easm:easm@localhost:5432/easm?sslmode=disable"))
	if e != nil {
		return e
	}
	defer db.DB.Close()
	if e = db.Migrate(ctx); e != nil {
		return e
	}
	resources, e := filepath.Abs(env("EASM_RESOURCES_DIR", "./resources"))
	if e != nil {
		return e
	}
	data, e := filepath.Abs(env("EASM_DATA_DIR", "./data"))
	if e != nil {
		return e
	}
	if e = os.MkdirAll(data, 0700); e != nil {
		return e
	}
	if *mode == "worker" {
		concurrency, _ := strconv.Atoi(env("EASM_WORKERS", "4"))
		if concurrency < 1 || concurrency > 16 {
			return fmt.Errorf("EASM_WORKERS must be 1–16")
		}
		services, _ := strconv.Atoi(env("EASM_NMAP_PROCESSES", "4"))
		tls, _ := strconv.Atoi(env("EASM_TLS_PROCESSES", "8"))
		screenshots, _ := strconv.Atoi(env("EASM_SCREENSHOT_PROCESSES", "1"))
		if services < 1 || services > 32 || tls < 1 || tls > 64 {
			return fmt.Errorf("EASM_NMAP_PROCESSES must be 1–32; EASM_TLS_PROCESSES must be 1–64")
		}
		if screenshots < 1 || screenshots > 8 {
			return fmt.Errorf("EASM_SCREENSHOT_PROCESSES must be 1–8")
		}
		w := worker.Worker{Store: db, Scanner: &scanner.Scanner{Store: db, DataDir: data, Resources: resources, ServiceProcesses: services, TLSProcesses: tls, ScreenshotProcesses: screenshots}, Concurrency: concurrency}
		return w.Run(ctx)
	}
	if e = db.Bootstrap(ctx, env("EASM_ADMIN_USER", "admin"), os.Getenv("EASM_ADMIN_PASSWORD"), resources); e != nil {
		return e
	}
	if *mode == "migrate" {
		return nil
	}
	if *mode != "server" {
		return fmt.Errorf("unknown mode")
	}
	app := &api.Server{Store: db, DataDir: data, WebDir: env("EASM_WEB_DIR", "./web/dist"), SecureCookie: env("EASM_COOKIE_SECURE", "false") == "true"}
	server := &http.Server{Addr: env("EASM_LISTEN", ":8080"), Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second}
	done := make(chan error, 1)
	go func() { slog.Info("API listening", "address", server.Addr); done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(c)
	case e := <-done:
		if e == http.ErrServerClosed {
			return nil
		}
		return e
	}
}
func main() {
	if e := run(); e != nil {
		slog.Error("fatal", "error", e)
		os.Exit(1)
	}
}

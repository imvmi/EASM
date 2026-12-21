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
	_ "time/tzdata"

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
	// Subcommands are convenient for release users; -mode remains available
	// for existing API/Worker deployments.
	defaultMode := "serve"
	if len(os.Args) > 1 && os.Args[1] != "" && os.Args[1][0] != '-' {
		defaultMode = os.Args[1]
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	mode := flag.String("mode", defaultMode, "serve, server, worker, migrate, backup or restore")
	dataDir := flag.String("data-dir", env("EASM_DATA_DIR", "./data"), "persistent data directory")
	output := flag.String("output", "", "new backup directory")
	backup := flag.String("backup", "", "backup directory to restore")
	flag.Parse()
	if *mode != "serve" && *mode != "server" && *mode != "worker" && *mode != "migrate" && *mode != "backup" && *mode != "restore" {
		return fmt.Errorf("unknown mode %q", *mode)
	}
	checkStartup(os.Geteuid(), slog.Default(), checkPCAP)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	data, e := filepath.Abs(*dataDir)
	if e != nil {
		return e
	}
	if *mode == "backup" {
		return backupData(ctx, data, *output)
	}
	if *mode == "restore" {
		return restoreData(ctx, *backup, data)
	}
	db, e := store.OpenLocal(ctx, data)
	if e != nil {
		return e
	}
	defer db.Close()
	resources := os.Getenv("EASM_RESOURCES_DIR")
	if e = os.MkdirAll(data, 0700); e != nil {
		return e
	}
	if *mode == "worker" {
		w, err := configuredWorker(db, data, resources)
		if err != nil {
			return err
		}
		return w.Run(ctx)
	}
	if e = db.Bootstrap(ctx, env("EASM_ADMIN_USER", "admin"), os.Getenv("EASM_ADMIN_PASSWORD"), resources); e != nil {
		return e
	}
	if *mode == "migrate" {
		return nil
	}
	app := &api.Server{Store: db, DataDir: data, WebDir: os.Getenv("EASM_WEB_DIR"), SecureCookie: env("EASM_COOKIE_SECURE", "false") == "true"}
	listen := ":8080"
	if *mode == "serve" {
		listen = "127.0.0.1:8080"
	}
	server := &http.Server{Addr: env("EASM_LISTEN", listen), Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second}
	var execute func(context.Context) error
	if *mode == "serve" {
		w, err := configuredWorker(db, data, resources)
		if err != nil {
			return err
		}
		execute = w.Run
	}
	return serve(ctx, server, execute)
}

func configuredWorker(db *store.Store, data, resources string) (*worker.Worker, error) {
	concurrency, _ := strconv.Atoi(env("EASM_WORKERS", "4"))
	if concurrency < 1 || concurrency > 16 {
		return nil, fmt.Errorf("EASM_WORKERS must be 1–16")
	}
	services, _ := strconv.Atoi(env("EASM_NMAP_PROCESSES", "4"))
	tls, _ := strconv.Atoi(env("EASM_TLS_PROCESSES", "8"))
	screenshots, _ := strconv.Atoi(env("EASM_SCREENSHOT_PROCESSES", "1"))
	if services < 1 || services > 32 || tls < 1 || tls > 64 {
		return nil, fmt.Errorf("EASM_NMAP_PROCESSES must be 1–32; EASM_TLS_PROCESSES must be 1–64")
	}
	if screenshots < 1 || screenshots > 8 {
		return nil, fmt.Errorf("EASM_SCREENSHOT_PROCESSES must be 1–8")
	}
	return &worker.Worker{Store: db, Scanner: &scanner.Scanner{Store: db, DataDir: data, Resources: resources, ServiceProcesses: services, TLSProcesses: tls, ScreenshotProcesses: screenshots}, Concurrency: concurrency}, nil
}
func main() {
	if e := run(); e != nil {
		slog.Error("fatal", "error", e)
		os.Exit(1)
	}
}

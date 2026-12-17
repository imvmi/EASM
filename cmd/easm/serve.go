package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// serve owns both lifetimes. It joins active jobs before the caller closes the
// store; startup failures and signals cancel both services.
func serve(parent context.Context, server *http.Server, execute func(context.Context) error) error {
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	httpDone := make(chan error, 1)
	go func() { httpDone <- server.Serve(listener) }()
	var workerDone chan error
	if execute != nil {
		workerDone = make(chan error, 1)
		go func() {
			err := execute(ctx)
			if err == nil && ctx.Err() == nil {
				err = fmt.Errorf("worker stopped unexpectedly")
			}
			workerDone <- err
		}()
	}
	slog.Info("EASM listening", "address", listener.Addr().String(), "worker", execute != nil)
	var httpErr, workerErr error
	httpFinished, workerFinished := false, execute == nil
	select {
	case <-ctx.Done():
	case httpErr = <-httpDone:
		httpFinished = true
	case workerErr = <-workerDone:
		workerFinished = true
	}
	cancel()
	shutdownCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	shutdownErr := server.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		_ = server.Close()
	}
	if !httpFinished {
		httpErr = <-httpDone
	}
	if !workerFinished {
		workerErr = <-workerDone
	}
	if errors.Is(httpErr, http.ErrServerClosed) {
		httpErr = nil
	}
	if errors.Is(workerErr, context.Canceled) {
		workerErr = nil
	}
	return errors.Join(httpErr, workerErr, shutdownErr)
}

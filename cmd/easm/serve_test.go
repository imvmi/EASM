package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeCancellationJoinsWorker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, finished := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, &http.Server{Addr: "127.0.0.1:0"}, func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			close(finished)
			return ctx.Err()
		})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not finish")
	}
	select {
	case <-finished:
	default:
		t.Fatal("returned before worker stopped")
	}
}

func TestServeBindFailureDoesNotStartWorker(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	started := make(chan struct{}, 1)
	err = serve(context.Background(), &http.Server{Addr: listener.Addr().String()}, func(context.Context) error { started <- struct{}{}; return nil })
	if err == nil {
		t.Fatal("bind failure lost")
	}
	select {
	case <-started:
		t.Fatal("started worker before binding HTTP listener")
	default:
	}
}

func TestServePropagatesWorkerFailure(t *testing.T) {
	want := errors.New("cannot initialize worker")
	err := serve(context.Background(), &http.Server{Addr: "127.0.0.1:0"}, func(context.Context) error { return want })
	if !errors.Is(err, want) {
		t.Fatal("worker failure lost", err)
	}
}

package probe

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestNativeConnectOpenClosedIPv6AndCancellation(t *testing.T) {
	t.Setenv("PATH", "")
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			ip := "127.0.0.1"
			if network == "tcp6" {
				ip = "::1"
			}
			listener, err := net.Listen(network, net.JoinHostPort(ip, "0"))
			if err != nil {
				t.Skip(err)
			}
			port := uint16(listener.Addr().(*net.TCPAddr).Port)
			opts := PortOptions{Mode: "connect", Concurrency: 2, Rate: 10000, Timeout: time.Second, Retries: 1}
			var status string
			if err := (NativePorts{}).Scan(context.Background(), ip, []uint16{port}, opts, func(r PortObservation) error { status = r.Status; return nil }); err != nil || status != "open" {
				t.Fatal(status, err)
			}
			listener.Close()
			if err := (NativePorts{}).Scan(context.Background(), ip, []uint16{port}, opts, func(r PortObservation) error { status = r.Status; return nil }); err != nil || status != "closed" {
				t.Fatal(status, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := (NativePorts{}).Scan(ctx, ip, []uint16{port}, opts, func(PortObservation) error { t.Error("callback after cancellation"); return nil }); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeSYNReportsUnavailableOrScansOpenClosed(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	opts := PortOptions{Mode: "syn", Concurrency: 2, Rate: 1000, Timeout: 200 * time.Millisecond, Retries: 0}
	var status string
	err = (NativePorts{}).Scan(context.Background(), "127.0.0.1", []uint16{port}, opts, func(r PortObservation) error { status = r.Status; return nil })
	if runtime.GOOS != "linux" {
		if !errors.Is(err, ErrSYNUnavailable) {
			t.Fatal(err)
		}
		return
	}
	if errors.Is(err, ErrSYNUnavailable) {
		t.Skip(err)
	}
	if err != nil || status != "open" {
		t.Fatal("SYN open", status, err)
	}
	listener.Close()
	err = (NativePorts{}).Scan(context.Background(), "127.0.0.1", []uint16{port}, opts, func(r PortObservation) error { status = r.Status; return nil })
	if err != nil || status != "closed" {
		t.Fatal("SYN refused", status, err)
	}
}

func TestSYNSourceReservationDoesNotListen(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux raw socket source reservation")
	}
	port, release, err := reserveSYNSource(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	address := (&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(port)}).String()
	if listener, err := net.Listen("tcp4", address); err == nil {
		listener.Close()
		t.Fatal("source tuple was not reserved")
	}
	if conn, err := net.DialTimeout("tcp4", address, time.Second); err == nil {
		conn.Close()
		t.Fatal("source reservation exposed a listening service")
	}
}

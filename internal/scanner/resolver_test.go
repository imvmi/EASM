package scanner

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestSnapshotResolverPinsAndDoesNotExpand(t *testing.T) {
	addr, closeFn, e := snapshotResolver([]target{{Host: "site.example.com", IP: "8.8.8.8"}, {Host: "site.example.com", IP: "1.1.1.1"}})
	if e != nil {
		t.Fatal(e)
	}
	defer closeFn()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", strings.TrimPrefix(addr, "udp:"))
	}}
	ips, e := r.LookupHost(context.Background(), "site.example.com")
	if e != nil || len(ips) != 2 {
		t.Fatalf("snapshot not returned: %v %v", ips, e)
	}
	ips, e = r.LookupHost(context.Background(), "unknown.example.com")
	if e == nil || len(ips) > 0 {
		t.Fatalf("unknown name resolved outside snapshot: %v %v", ips, e)
	}
}

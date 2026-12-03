package scanner

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// snapshotResolver pins httpx's DNS lookups to the already-filtered DNS snapshot.
// It is an adapter, not a discovery resolver: unknown names never leave this socket.
func snapshotResolver(targets []target) (string, func(), error) {
	return snapshotResolverAt(targets, "127.0.0.1:0")
}
func snapshotResolverAt(targets []target, address string) (string, func(), error) {
	conn, e := net.ListenPacket("udp", address)
	if e != nil {
		return "", nil, e
	}
	hosts := map[string][]netip.Addr{}
	for _, t := range targets {
		a, e := netip.ParseAddr(t.IP)
		if e == nil {
			hosts[t.Host] = append(hosts[t.Host], a)
		}
	}
	go func() {
		buffer := make([]byte, 65536)
		for {
			n, peer, e := conn.ReadFrom(buffer)
			if e != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil {
				continue
			}
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, Authoritative: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true}, Questions: query.Questions}
			for _, q := range query.Questions {
				host := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
				for _, a := range hosts[host] {
					header := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}
					if q.Type == dnsmessage.TypeA && a.Is4() {
						header.Type = dnsmessage.TypeA
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: a.As4()}})
					}
					if q.Type == dnsmessage.TypeAAAA && a.Is6() {
						header.Type = dnsmessage.TypeAAAA
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
					}
				}
			}
			packed, e := response.Pack()
			if e == nil {
				conn.WriteTo(packed, peer)
			}
		}
	}()
	return "udp:" + conn.LocalAddr().String(), func() { conn.Close() }, nil
}

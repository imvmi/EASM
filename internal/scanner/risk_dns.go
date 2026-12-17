package scanner

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type dnsEvidence struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Resolver    string      `json:"resolver"`
	At          time.Time   `json:"at"`
	RCode       string      `json:"rcode"`
	Error       string      `json:"error,omitempty"`
	Answers     []dnsAnswer `json:"answers"`
	NegativeTTL uint32      `json:"negative_ttl,omitempty"`
}
type dnsAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}
type dnsTrace struct {
	Resolver string        `json:"resolver"`
	Chain    []string      `json:"chain"`
	IPs      []string      `json:"ips"`
	Terminal string        `json:"terminal"`
	State    string        `json:"state"`
	Queries  []dnsEvidence `json:"queries"`
}

type riskLookup func(context.Context, string, string, dnsmessage.Type) dnsEvidence

// Query each hop explicitly: recursive NXDOMAIN responses can also contain a
// CNAME answer and must not be mistaken for absence of the original name.
func traceDNS(ctx context.Context, host, resolver string, lookup riskLookup) dnsTrace {
	t := dnsTrace{Resolver: resolver, Chain: []string{}, IPs: []string{}, State: "inconclusive"}
	seen := map[string]bool{}
	name := host
	for hop := 0; hop < 16; hop++ {
		t.Terminal = name
		if seen[name] {
			t.State = "loop"
			return t
		}
		seen[name] = true
		q := lookup(ctx, name, resolver, dnsmessage.TypeCNAME)
		t.Queries = append(t.Queries, q)
		if q.Error != "" {
			return t
		}
		next := ""
		for _, a := range q.Answers {
			if a.Name == name && a.Type == "CNAME" {
				next = a.Value
				break
			}
		}
		if next != "" {
			t.Chain = append(t.Chain, next)
			name = next
			continue
		}
		if q.RCode == "NXDOMAIN" {
			t.State = "nxdomain"
			return t
		}
		if q.RCode != "NOERROR" {
			return t
		}
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			q = lookup(ctx, name, resolver, typ)
			t.Queries = append(t.Queries, q)
			if q.Error != "" || q.RCode != "NOERROR" {
				return t
			}
			for _, a := range q.Answers {
				// A changed CNAME while tracing requires a fresh observation.
				if a.Name == name && a.Type == "CNAME" {
					return t
				}
				if a.Name == name && (a.Type == "A" || a.Type == "AAAA") {
					t.IPs = append(t.IPs, a.Value)
				}
			}
		}
		t.State = "nodata"
		if len(t.IPs) > 0 {
			t.State = "resolved"
		}
		return t
	}
	t.State = "depth_limit"
	return t
}

func queryRiskDNS(ctx context.Context, host, resolver string, typ dnsmessage.Type) dnsEvidence {
	e := dnsEvidence{Name: host, Type: dnsType(typ), Resolver: resolver, At: time.Now().UTC(), Answers: []dnsAnswer{}}
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		e.Error = err.Error()
		return e
	}
	var nonce [2]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		e.Error = err.Error()
		return e
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(nonce[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}}}
	wire, err := query.Pack()
	if err != nil {
		e.Error = err.Error()
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	exchange := func(network string) (dnsmessage.Message, error) {
		var msg dnsmessage.Message
		conn, err := (&net.Dialer{}).DialContext(ctx, network, resolver)
		if err != nil {
			return msg, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		payload := wire
		if network == "tcp" {
			payload = append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...)
		}
		if _, err = conn.Write(payload); err != nil {
			return msg, err
		}
		buf := make([]byte, 65535)
		var n int
		if network == "tcp" {
			var size [2]byte
			if _, err = io.ReadFull(conn, size[:]); err != nil {
				return msg, err
			}
			n = int(binary.BigEndian.Uint16(size[:]))
			_, err = io.ReadFull(conn, buf[:n])
		} else {
			n, err = conn.Read(buf)
		}
		if err != nil {
			return msg, err
		}
		if err = msg.Unpack(buf[:n]); err != nil {
			return msg, err
		}
		if !msg.Response || msg.ID != query.ID || len(msg.Questions) != 1 || msg.Questions[0] != query.Questions[0] {
			return msg, fmt.Errorf("DNS response does not match query")
		}
		return msg, nil
	}
	msg, err := exchange("udp")
	if err == nil && msg.Truncated {
		msg, err = exchange("tcp")
	}
	if err != nil {
		e.Error = err.Error()
		return e
	}
	if msg.Truncated {
		e.Error = "truncated TCP response"
		return e
	}
	e.RCode = map[dnsmessage.RCode]string{dnsmessage.RCodeSuccess: "NOERROR", dnsmessage.RCodeNameError: "NXDOMAIN", dnsmessage.RCodeServerFailure: "SERVFAIL", dnsmessage.RCodeRefused: "REFUSED"}[msg.RCode]
	if e.RCode == "" {
		e.RCode = fmt.Sprint(int(msg.RCode))
	}
	for _, a := range msg.Answers {
		v := ""
		switch b := a.Body.(type) {
		case *dnsmessage.CNAMEResource:
			v = strings.TrimSuffix(strings.ToLower(b.CNAME.String()), ".")
		case *dnsmessage.AResource:
			v = net.IP(b.A[:]).String()
		case *dnsmessage.AAAAResource:
			v = net.IP(b.AAAA[:]).String()
		case *dnsmessage.MXResource:
			v = strings.TrimSuffix(strings.ToLower(b.MX.String()), ".")
		case *dnsmessage.NSResource:
			v = strings.TrimSuffix(strings.ToLower(b.NS.String()), ".")
		case *dnsmessage.TXTResource:
			v = strings.Join(b.TXT, "")
		}
		if v != "" {
			e.Answers = append(e.Answers, dnsAnswer{strings.TrimSuffix(strings.ToLower(a.Header.Name.String()), "."), dnsType(a.Header.Type), v, a.Header.TTL})
		}
	}
	for _, a := range msg.Authorities {
		if soa, ok := a.Body.(*dnsmessage.SOAResource); ok {
			e.NegativeTTL = min(a.Header.TTL, soa.MinTTL)
		}
	}
	return e
}
func dnsType(t dnsmessage.Type) string {
	switch t {
	case dnsmessage.TypeA:
		return "A"
	case dnsmessage.TypeAAAA:
		return "AAAA"
	case dnsmessage.TypeCNAME:
		return "CNAME"
	case dnsmessage.TypeMX:
		return "MX"
	case dnsmessage.TypeNS:
		return "NS"
	case dnsmessage.TypeTXT:
		return "TXT"
	}
	return fmt.Sprint(t)
}

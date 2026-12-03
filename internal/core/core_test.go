package core

import (
	"testing"
	"time"
)

func TestDomainScopeAndAddressPolicy(t *testing.T) {
	for _, s := range []string{"https://example.com", "x.example.com/", "-bad.example.com", "127.0.0.1", "example.com;touch x", "*.example.com"} {
		if d, e := Domain(s); e == nil {
			t.Errorf("accepted %s as %s", s, d)
		}
	}
	d, e := Domain("  WWW.Example.COM. ")
	if e != nil || d != "www.example.com" {
		t.Fatal(d, e)
	}
	for _, s := range []string{"evil-example.com", "example.com.evil.net", "notexample.com"} {
		if InScope(s, "example.com") {
			t.Errorf("scope escaped: %s", s)
		}
	}
	if !InScope("a.b.example.com", "example.com") {
		t.Fatal("deep passive domain rejected")
	}
	p := DefaultPolicy()
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.1.1", "192.0.2.1", "::1", "::ffff:10.0.0.1", "2001:db8::1", "224.0.0.1"} {
		if AllowedIP(s, p) {
			t.Errorf("unsafe address accepted: %s", s)
		}
	}
	if !AllowedIP("8.8.8.8", p) {
		t.Fatal("public IPv4 rejected")
	}
	if AllowedIP("2606:4700:4700::1111", p) {
		t.Fatal("IPv6 enabled implicitly")
	}
	p.IPv6 = true
	if !AllowedIP("2606:4700:4700::1111", p) {
		t.Fatal("public IPv6 rejected")
	}
	p.AllowPrivate = true
	if !AllowedIP("10.0.0.1", p) {
		t.Fatal("explicit private policy ignored")
	}
}
func TestDictionaryCleaning(t *testing.T) {
	content, m := CleanDictionary([]byte("\ufeffWWW\r\nwww\n api \nfoo.bar\n_bad\n-x\n\n"))
	if content != "api\nwww\n" || m.Valid != 2 || m.Duplicates != 1 || m.Dotted != 1 || m.Invalid != 2 || m.Original != 6 {
		t.Fatalf("unexpected dictionary: %q %+v", content, m)
	}
}
func TestScheduleTimezoneAndWeekly(t *testing.T) {
	p := DefaultPolicy()
	now := time.Date(2026, 12, 2, 19, 0, 0, 0, time.UTC)
	n := p.Next(now)
	if n.Format(time.RFC3339) != "2026-12-03T18:00:00Z" {
		t.Fatal(n)
	}
	p.Schedule = "weekly"
	n = p.Next(now)
	loc, _ := time.LoadLocation(p.Timezone)
	if n.In(loc).Weekday() != time.Monday || n.In(loc).Hour() != 2 {
		t.Fatal(n)
	}
	p.Schedule = "manual"
	if p.Next(now) != nil {
		t.Fatal("manual scheduled")
	}
}

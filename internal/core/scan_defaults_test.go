package core

import (
	"reflect"
	"strings"
	"testing"
)

func TestTCPPortSelectionValidationAndDefaultParity(t *testing.T) {
	ports, err := ParseTCPPorts(DefaultTopPorts)
	if err != nil || len(ports) != 1000 || Hash([]byte(DefaultTopPorts+"\n")) != "8b3ba01cc2676084c6a6880edec805df264851b1607503b0b7090e12748fdcad" {
		t.Fatal("default port set changed", len(ports), err)
	}
	ports, err = ParseTCPPorts("443,80 8000-8002\n80,8001-8003")
	if err != nil || !reflect.DeepEqual(ports, []uint16{80, 443, 8000, 8001, 8002, 8003}) {
		t.Fatal(ports, err)
	}
	for _, invalid := range []string{"", ",,", "0", "65536", "-80", "443-80", "1-2-3", "https", "+80", "80;443", strings.Repeat("1", 65537)} {
		p := DefaultPolicy()
		p.Ports = "custom"
		p.CustomPorts = invalid
		if p.Validate() == nil {
			t.Fatalf("accepted invalid ports %q", invalid)
		}
	}
	p := DefaultPolicy()
	p.Ports = "custom"
	p.CustomPorts = "1-65535,1-65535"
	selection, err := p.PortSelection()
	if err != nil || selection != "1-65535" {
		t.Fatal(selection, err)
	}
	ports, err = ParseTCPPorts(selection)
	if err != nil || len(ports) != 65535 {
		t.Fatal(len(ports), err)
	}
	if p.EffectivePortScanMode() != "connect" {
		t.Fatal("custom ports should default to ordinary-user Connect")
	}
}

func TestResolverDefaultsPrecedenceAndIsolation(t *testing.T) {
	p := DefaultPolicy()
	if err := p.FreezeResolvers(SourceConfig{}); err != nil {
		t.Fatal(err)
	}
	p.Resolvers[0] = "9.9.9.9"
	if DefaultResolvers()[0] != "1.1.1.1" {
		t.Fatal("mutable global defaults")
	}
	p.Resolvers = nil
	global := SourceConfig{Resolvers: []string{"8.8.8.8:5353"}}
	if err := p.FreezeResolvers(global); err != nil {
		t.Fatal(err)
	}
	global.Resolvers[0] = "9.9.9.9"
	if p.Resolvers[0] != "8.8.8.8:5353" {
		t.Fatal("snapshot aliases settings")
	}
	p.Resolvers = []string{"[::1]:5353"}
	if err := p.FreezeResolvers(global); err != nil || p.Resolvers[0] != "[::1]:5353" {
		t.Fatal(p, err)
	}
	for _, invalid := range []string{"example.com", "1.1.1.1:0", "::1:99999"} {
		p.Resolvers = []string{invalid}
		if p.Validate() == nil {
			t.Fatalf("accepted resolver %s", invalid)
		}
	}
}

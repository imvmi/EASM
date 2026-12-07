package core

import "testing"

func TestBindingRulesRequireProviderAndSpecificResponse(t *testing.T) {
	for _, rule := range BindingRules {
		if MatchBinding([]string{"app." + rule.Suffix}, rule.Statuses[0], rule.Marker) == nil {
			t.Fatal(rule)
		}
		for _, name := range []string{"evil" + rule.Suffix, rule.Suffix + ".example.com", "unrelated.test"} {
			if MatchBinding([]string{name}, rule.Statuses[0], rule.Marker) != nil {
				t.Fatal("suffix boundary bypass", name)
			}
		}
		if MatchBinding([]string{rule.Suffix}, 200, rule.Marker) != nil || MatchBinding([]string{rule.Suffix}, 404, "Not Found") != nil {
			t.Fatal("generic error or success accepted")
		}
	}
	c := DefaultCloudConfig()
	a := c.AssessEntry("xxx.com", []string{"xxx.com.w.kunluncan.com"}, "")
	if !a.Shared || !a.HostOnly || a.PortScan != "skip" || a.ServiceScan != "skip" || a.Matches[0].Provider != "aliyun" {
		t.Fatal(a)
	}
	if c.AssessEntry("xxx.com", []string{"xxx.com.w.kunluncan.com.attacker.test"}, "").Shared {
		t.Fatal("CDN suffix boundary ignored")
	}
	if MatchBinding([]string{"xxx.com.w.kunluncan.com"}, 404, "Tengine 404 Not Found") != nil {
		t.Fatal("CDN error mistaken for takeover")
	}
}

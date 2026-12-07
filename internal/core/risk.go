package core

import "strings"

const RiskRuleVersion = "2026-12-07.1"

// These fingerprints establish a missing binding/resource, not claimability.
// Both the provider's DNS namespace and its specific response must match.
type BindingRule struct {
	ID, Provider, Suffix, Marker, Source string
	Statuses                             []int
}

var BindingRules = []BindingRule{
	{"github-pages-unbound", "github", "github.io", "There isn't a GitHub Pages site here.", "https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages", []int{404}},
	{"fastly-unknown-domain", "fastly", "fastly.net", "Fastly error: unknown domain:", "https://www.fastly.com/documentation/guides/full-site-delivery/domains-and-origins/working-with-domains/", []int{500, 503}},
	{"s3-missing-bucket", "aws", "amazonaws.com", "<Code>NoSuchBucket</Code>", "https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html", []int{404}},
}

func MatchBinding(names []string, status int, body string) *BindingRule {
	for _, r := range BindingRules {
		matched := false
		for _, n := range names {
			if InScope(strings.TrimSuffix(strings.ToLower(n), "."), r.Suffix) {
				matched = true
			}
		}
		if !matched {
			continue
		}
		for _, code := range r.Statuses {
			if code == status && strings.Contains(body, r.Marker) {
				v := r
				return &v
			}
		}
	}
	return nil
}

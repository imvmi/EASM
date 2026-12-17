package main

import "testing"

func TestStorageDefaultPreservesConfiguredDeployments(t *testing.T) {
	for _, tc := range []struct{ backend, url, want string }{
		{"", "", "sqlite"},
		{"", "postgres://existing/business", "postgres"},
		{"sqlite", "postgres://existing/business", "sqlite"},
		{"postgres", "", "postgres"},
		{"typo", "", "typo"}, // Invalid explicit values must reach validation.
	} {
		t.Run(tc.backend+"/"+tc.want, func(t *testing.T) {
			t.Setenv("EASM_STORAGE", tc.backend)
			t.Setenv("DATABASE_URL", tc.url)
			if got := defaultStorage(); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

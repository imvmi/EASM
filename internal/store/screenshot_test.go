package store

import (
	"context"
	"strings"
	"testing"

	"easm/internal/core"
)

func TestScreenshotsDoNotCreateHTTPChangeEvents(t *testing.T) {
	a := map[string]any{"url": "https://example.com", "backends": []any{map[string]any{"status_code": 200}}}
	b := map[string]any{"url": "https://example.com", "backends": a["backends"], "screenshots": []any{map[string]any{"captured_at": "2026-12-04", "path": "runs/image.png"}}}
	r, e := prepareRecords(context.Background(), []core.Record{{Kind: "web", Key: "https://example.com", Data: a}, {Kind: "web", Key: "https://example.com", Data: b}})
	if e != nil {
		t.Fatal(e)
	}
	if r[0].Fingerprint != r[1].Fingerprint || !strings.Contains(string(r[1].Data), "screenshots") {
		t.Fatal("screenshot must be retained as evidence without changing HTTP fingerprint")
	}
}

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestStartupChecksOnlyWarnForRootAndNonRoot(t *testing.T) {
	missing := errors.New("library not found")
	for _, uid := range []int{0, 10001} {
		for _, available := range []bool{false, true} {
			var logs bytes.Buffer
			calls := 0
			checkStartup(uid, slog.New(slog.NewTextHandler(&logs, nil)), func() (string, error) {
				calls++
				if !available {
					return "", missing
				}
				return "libpcap fixture", nil
			})
			if calls != 1 {
				t.Fatalf("uid=%d available=%v calls=%d", uid, available, calls)
			}
			if strings.Contains(logs.String(), "当前不是 root") != (uid != 0) {
				t.Fatalf("wrong privilege warning: %s", logs.String())
			}
			if strings.Contains(logs.String(), "已检测到 libpcap") != available {
				t.Fatalf("wrong dependency status: %s", logs.String())
			}
			if !available && (!strings.Contains(logs.String(), "程序继续启动") || !strings.Contains(logs.String(), missing.Error())) {
				t.Fatal(logs.String())
			}
		}
	}
}

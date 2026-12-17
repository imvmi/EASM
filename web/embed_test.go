package web

import (
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedFrontendAndSPARoutes(t *testing.T) {
	handler := Handler(nil)
	for _, route := range []string{"/", "/projects/123", "/inventory"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", route, nil))
		if response.Code != 200 || !strings.Contains(response.Body.String(), "<html") {
			t.Fatalf("%s: %d %s", route, response.Code, response.Body.String())
		}
	}
	assets, err := fs.Glob(bundled, "dist/assets/*.js")
	if err != nil || len(assets) == 0 {
		t.Fatal("embedded bundle missing", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", strings.TrimPrefix(assets[0], "dist"), nil))
	if response.Code != 200 || !strings.Contains(response.Header().Get("Content-Type"), "javascript") {
		t.Fatal("bundle not served", response.Code, response.Header())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/assets/missing.js", nil))
	if response.Code != 404 {
		t.Fatal("missing bundle served as HTML", response.Code)
	}
}

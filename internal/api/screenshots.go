package api

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
)

var screenshotPath = regexp.MustCompile(`^runs/[0-9]+/[0-9]+/[0-9]+/screenshot-[a-f0-9]{64}\.png$`)

func (s *Server) screenshot(w http.ResponseWriter, r *http.Request) {
	_, asset, ok := s.inventoryAsset(w, r)
	if !ok {
		return
	}
	data, _ := asset["data"].(map[string]any)
	shots, _ := data["screenshots"].([]any)
	if asset["kind"] == "web" && (asset["data_scope"] == "root" || asset["data_scope"] == "aggregate") {
		for _, item := range shots {
			shot, _ := item.(map[string]any)
			path, _ := shot["path"].(string)
			if shot["id"] != r.PathValue("shot") || !screenshotPath.MatchString(path) {
				continue
			}
			root, e := os.OpenRoot(s.DataDir)
			if e != nil {
				fail(w, 500, e)
				return
			}
			defer root.Close()
			f, e := root.Open(path)
			if os.IsNotExist(e) {
				fail(w, 410, fmt.Errorf("screenshot expired"))
				return
			}
			if e != nil {
				fail(w, 500, e)
				return
			}
			defer f.Close()
			stat, e := f.Stat()
			if e != nil {
				fail(w, 500, e)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			http.ServeContent(w, r, "screenshot.png", stat.ModTime(), f)
			return
		}
	}
	fail(w, 404, fmt.Errorf("screenshot not associated with this root asset"))
}

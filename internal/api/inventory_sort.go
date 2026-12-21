package api

import (
	"fmt"
	"net/http"
	"strings"
)

func inventorySortKey(r *http.Request) string {
	if key := r.URL.Query().Get("sort"); key != "" {
		return key
	}
	return "seen"
}

func inventoryOrder(r *http.Request) (string, error) {
	key := inventorySortKey(r)
	if _, ok := localSortFields(r.URL.Query().Get("kind"))[key]; !ok {
		return "", fmt.Errorf("invalid inventory sort")
	}
	dir := r.URL.Query().Get("direction")
	if dir == "" {
		dir = "asc"
		if key == "seen" {
			dir = "desc"
		}
	}
	if !oneOf(dir, "asc", "desc") {
		return "", fmt.Errorf("invalid inventory sort direction")
	}
	// Missing values remain last in both directions; key/id provide stable pages.
	dir = strings.ToUpper(dir)
	if key == "seen" {
		return `sort_value ` + dir + ` NULLS LAST,id ` + dir, nil
	}
	return `sort_value ` + dir + ` NULLS LAST,key ` + dir + `,id ` + dir, nil
}

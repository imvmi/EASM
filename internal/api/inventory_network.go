package api

import (
	"fmt"
	"net/http"
)

// Closed whitelist shared by summaries, lists and exports.
func inventoryNetworkFilter(r *http.Request) (string, error) {
	switch r.URL.Query().Get("network") {
	case "", "all":
		return "true", nil
	case "external":
		return "network_external", nil
	case "internal":
		return "network_internal", nil
	case "unknown":
		return "NOT network_external AND NOT network_internal", nil
	default:
		return "", fmt.Errorf("invalid network filter")
	}
}

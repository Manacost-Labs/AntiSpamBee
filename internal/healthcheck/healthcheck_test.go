package healthcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeChecksHTTP200AndRejectsFailures(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
	}))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")

	if err := Probe(context.Background(), addr, "/readyz"); err != nil {
		t.Fatalf("Probe(200) error = %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := Probe(context.Background(), addr, "/readyz"); err == nil {
		t.Fatal("Probe(503) succeeded, want error")
	}
}

func TestProbeURLNormalizesWildcardBind(t *testing.T) {
	for _, tc := range []struct {
		addr, path, want string
	}{
		{":8080", "/readyz", "http://127.0.0.1:8080/readyz"},
		{"0.0.0.0:8081", "readyz", "http://127.0.0.1:8081/readyz"},
		{"[::]:8082", "/healthz", "http://127.0.0.1:8082/healthz"},
	} {
		got, err := probeURL(tc.addr, tc.path)
		if err != nil || got != tc.want {
			t.Errorf("probeURL(%q, %q) = %q, %v; want %q", tc.addr, tc.path, got, err, tc.want)
		}
	}
	if _, err := probeURL("invalid", "/readyz"); err == nil {
		t.Fatal("expected error for invalid address")
	}
}

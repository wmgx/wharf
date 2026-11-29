package sso

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestInFlightLimitAndRelease(t *testing.T) {
	m := &InFlight{Max: 1, Wait: caddy.Duration(20 * time.Millisecond)}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	slow := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
		return nil
	})
	fast := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	go func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "https://a.example.test/", nil)
		done <- m.ServeHTTP(w, r, slow)
	}()
	<-entered

	// 并发超出上限且等待超时后返回 503。
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "https://a.example.test/", nil)
	if err := m.ServeHTTP(w2, r2, fast); err != nil {
		t.Fatal(err)
	}
	if w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when saturated, got %d", w2.Code)
	}
	if w2.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 503")
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// 槽位释放后应恢复正常放行。
	w3 := httptest.NewRecorder()
	r3 := httptest.NewRequest("GET", "https://a.example.test/", nil)
	if err := m.ServeHTTP(w3, r3, fast); err != nil {
		t.Fatal(err)
	}
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 after release, got %d", w3.Code)
	}
}

func TestInFlightCancelWhileWaiting(t *testing.T) {
	m := &InFlight{Max: 1, Wait: caddy.Duration(5 * time.Second)}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	m.sem <- struct{}{}
	defer func() { <-m.sem }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://a.example.test/", nil).WithContext(ctx)
	start := time.Now()
	err := m.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("next handler should not run when context cancelled")
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("expected prompt exit on context cancel")
	}
}

func TestInFlightCaddyfileParse(t *testing.T) {
	d := caddyfile.NewTestDispenser("wharf_inflight 8 2s")
	var m InFlight
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatal(err)
	}
	if m.Max != 8 || time.Duration(m.Wait) != 2*time.Second {
		t.Fatalf("unexpected parsed config: %+v", m)
	}

	d2 := caddyfile.NewTestDispenser("wharf_inflight {\n\tmax 4\n\twait 500ms\n}")
	var m2 InFlight
	if err := m2.UnmarshalCaddyfile(d2); err != nil {
		t.Fatal(err)
	}
	if m2.Max != 4 || time.Duration(m2.Wait) != 500*time.Millisecond {
		t.Fatalf("unexpected parsed block config: %+v", m2)
	}
}

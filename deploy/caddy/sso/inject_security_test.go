package sso

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestInjectAuthOnlyStripsGateCookiesOnEveryForwardedBranch(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pubB64 := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	now := int64(1700000000)
	validJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-10, now+300)

	m := newTestInject(t, "console.log('admin');", func(in *Inject) {
		in.Paths = []string{"/login"}
		in.AuthOnly = true
		in.PublicKey = pubB64
		in.now = func() time.Time { return time.Unix(now, 0) }
	})

	secretCookies := "wharf_gate=" + validJWT + "; wharf_gate_rt=long-lived-rt; wharf_sso=1; wharf_native=1; app=keep"

	cases := []struct {
		name    string
		method  string
		target  string
		rawPath string
		headers map[string]string
	}{
		{
			name:   "路径规范化失败",
			method: http.MethodGet,
			target: "https://blog.example.test/login/../secret",
		},
		{
			name:    "编码反斜杠路径规范化失败",
			method:  http.MethodGet,
			target:  "https://blog.example.test/login/a",
			rawPath: "/login/%5cbad",
		},
		{
			name:   "非匹配路径",
			method: http.MethodGet,
			target: "https://blog.example.test/posts/1",
			headers: map[string]string{
				"Accept": "text/html",
			},
		},
		{
			name:   "非 GET 请求 POST",
			method: http.MethodPost,
			target: "https://blog.example.test/login",
		},
		{
			name:   "HEAD 请求",
			method: http.MethodHead,
			target: "https://blog.example.test/login",
		},
		{
			name:   "XHR JSON 请求",
			method: http.MethodGet,
			target: "https://blog.example.test/login",
			headers: map[string]string{
				"Accept":         "application/json",
				"Sec-Fetch-Dest": "empty",
			},
		},
		{
			name:   "静态资源请求",
			method: http.MethodGet,
			target: "https://blog.example.test/login/app.js",
			headers: map[string]string{
				"Accept":         "*/*",
				"Sec-Fetch-Dest": "script",
			},
		},
		{
			name:   "WebSocket 升级请求",
			method: http.MethodGet,
			target: "https://blog.example.test/login/ws",
			headers: map[string]string{
				"Connection": "Upgrade",
				"Upgrade":    "websocket",
			},
		},
		{
			name:   "SSE 请求",
			method: http.MethodGet,
			target: "https://blog.example.test/login/events",
			headers: map[string]string{
				"Accept": "text/event-stream",
			},
		},
		{
			name:   "无 sso 时 /_wharf/login 也不得透传给源站",
			method: http.MethodGet,
			target: "https://blog.example.test/_wharf/login",
		},
		{
			name:   "带 Range 且无显式 text/html",
			method: http.MethodGet,
			target: "https://blog.example.test/login/file.bin",
			headers: map[string]string{
				"Accept": "*/*",
				"Range":  "bytes=0-15",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotCookie string
			var called bool
			upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				called = true
				gotCookie = r.Header.Get("Cookie")
				w.WriteHeader(http.StatusOK)
				return nil
			})
			req := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.rawPath != "" {
				req.URL.RawPath = tc.rawPath
			}
			req.Header.Set("Cookie", secretCookies)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			if err := m.ServeHTTP(rec, req, upstream); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatalf("expected request to forward to upstream")
			}
			if strings.Contains(gotCookie, "wharf_gate") || strings.Contains(gotCookie, "wharf_sso") {
				t.Fatalf("gate cookie leaked to upstream: %q", gotCookie)
			}
			if gotCookie != "app=keep" {
				t.Fatalf("expected only app cookie preserved, got %q", gotCookie)
			}
		})
	}

	// 串联在带 app_login 的 SSO 后：只有 /_wharf/login（走控制面 @wharf_site）保留门禁 Cookie，/_wharf/logout 仍剥离。
	ssoMod := &SSO{Public: true, AppLogin: true, PublicKey: pubB64, Core: "https://core.example.test", Login: "https://core.example.test"}
	if err := ssoMod.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	var loginCookie, logoutCookie string
	siteHandler := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return m.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			if r.URL.Path == "/_wharf/login" {
				loginCookie = r.Header.Get("Cookie")
			} else {
				logoutCookie = r.Header.Get("Cookie")
			}
			w.WriteHeader(http.StatusOK)
			return nil
		}))
	})
	reqLogin := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/login", nil)
	reqLogin.Header.Set("Cookie", secretCookies)
	if err := ssoMod.ServeHTTP(httptest.NewRecorder(), reqLogin, siteHandler); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loginCookie, "wharf_gate="+validJWT) || !strings.Contains(loginCookie, "wharf_gate_rt=long-lived-rt") {
		t.Fatalf("/_wharf/login should keep gate cookies for core @wharf_site, got %q", loginCookie)
	}

	reqLogout := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/logout", nil)
	reqLogout.Header.Set("Cookie", secretCookies)
	if err := ssoMod.ServeHTTP(httptest.NewRecorder(), reqLogout, siteHandler); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logoutCookie, "wharf_gate") {
		t.Fatalf("/_wharf/logout should strip gate cookies, got %q", logoutCookie)
	}
}

func TestInjectAuthOnlyRejectsCrossSiteExpiredAndRevokedTokens(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pubB64 := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	now := int64(1700000000)

	m := newTestInject(t, "console.log('secret');", func(in *Inject) {
		in.AuthOnly = true
		in.PublicKey = pubB64
		in.now = func() time.Time { return time.Unix(now, 0) }
	})
	m.revocations = &revocationPoll{cutoffs: map[string]int64{"admin": now - 5}}
	t.Cleanup(func() { m.revocations = nil })

	otherSiteJWT := tokenAt(key, "EdDSA", "wharf", "other.example.test", now-1, now+300)
	expiredJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-600, now-CLOCK_SKEW-10)
	revokedJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-10, now+300)
	freshJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-1, now+300)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	for _, tc := range []struct {
		name string
		jwt  string
	}{
		{"其他站点 aud 凭据", otherSiteJWT},
		{"已过期凭据", expiredJWT},
		{"已吊销凭据", revokedJWT},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
		req.Header.Set("Cookie", "wharf_gate="+tc.jwt)
		if err := m.ServeHTTP(rec, req, next); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s must get 404, got %d", tc.name, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
			t.Fatalf("%s 404 must forbid shared cache, got %q", tc.name, cc)
		}
	}

	// 新签发于吊销截断之后的有效凭据允许读取
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	reqOK.Header.Set("Cookie", "wharf_gate="+freshJWT)
	if err := m.ServeHTTP(recOK, reqOK, next); err != nil {
		t.Fatal(err)
	}
	if recOK.Code != http.StatusOK {
		t.Fatalf("fresh valid token should get 200, got %d", recOK.Code)
	}
}

func TestInjectAuthOnly304AndIfModifiedSinceAndRangeAndMultiMemberGzip(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pubB64 := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	now := int64(1700000000)
	validJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-10, now+300)

	m := newTestInject(t, "console.log('v2');", func(in *Inject) {
		in.Paths = []string{"/login"}
		in.AuthOnly = true
		in.PublicKey = pubB64
		in.now = func() time.Time { return time.Unix(now, 0) }
	})

	// 1. auth_only 未登录 + 304 -> 必须禁止共享缓存
	upstream304 := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusNotModified)
		return nil
	})
	recAnon304 := httptest.NewRecorder()
	reqAnon304 := httptest.NewRequest(http.MethodGet, "https://blog.example.test/login", nil)
	reqAnon304.Header.Set("Accept", "text/html")
	reqAnon304.Header.Set("If-Modified-Since", "Mon, 01 Jan 2026 00:00:00 GMT")
	if err := m.ServeHTTP(recAnon304, reqAnon304, upstream304); err != nil {
		t.Fatal(err)
	}
	if recAnon304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", recAnon304.Code)
	}
	if cc := recAnon304.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("unauthenticated auth_only 304 must forbid shared cache, got %q", cc)
	}
	if !strings.Contains(recAnon304.Header().Get("Vary"), "Cookie") {
		t.Fatalf("unauthenticated auth_only 304 missing Vary: Cookie, got %v", recAnon304.Header().Values("Vary"))
	}

	// 已登录 + 上游直接回 304（无 If-None-Match 命中）-> 同样禁止共享缓存
	recAuthed304 := httptest.NewRecorder()
	reqAuthed304 := httptest.NewRequest(http.MethodGet, "https://blog.example.test/login", nil)
	reqAuthed304.Header.Set("Accept", "text/html")
	reqAuthed304.Header.Set("Cookie", "wharf_gate="+validJWT)
	if err := m.ServeHTTP(recAuthed304, reqAuthed304, upstream304); err != nil {
		t.Fatal(err)
	}
	if recAuthed304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", recAuthed304.Code)
	}
	if cc := recAuthed304.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("authenticated auth_only 304 must forbid shared cache, got %q", cc)
	}

	// 2. 脚本更新后仅带 If-Modified-Since（无 ETag / 无 If-None-Match）：删除 IMS，拿到新 200 和新脚本
	htmlBody := "<html><body>hello</body></html>"
	var sawIMS string
	upstreamLM := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		sawIMS = r.Header.Get("If-Modified-Since")
		if sawIMS != "" {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Last-Modified", "Mon, 01 Jan 2026 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(htmlBody))
		return err
	})
	recIMS := httptest.NewRecorder()
	reqIMS := httptest.NewRequest(http.MethodGet, "https://blog.example.test/login", nil)
	reqIMS.Header.Set("Accept", "text/html")
	reqIMS.Header.Set("Cookie", "wharf_gate="+validJWT)
	reqIMS.Header.Set("If-Modified-Since", "Mon, 01 Jan 2026 00:00:00 GMT")
	if err := m.ServeHTTP(recIMS, reqIMS, upstreamLM); err != nil {
		t.Fatal(err)
	}
	if sawIMS != "" {
		t.Fatalf("If-Modified-Since should be stripped when If-None-Match did not match, got %q", sawIMS)
	}
	if recIMS.Code != http.StatusOK || !strings.Contains(recIMS.Body.String(), m.scriptHash) {
		t.Fatalf("expected fresh 200 with updated script hash, got %d %q", recIMS.Code, recIMS.Body.String())
	}

	// 3. 带 Range 且 Accept 无显式 text/html（如 */* 或空）：不拦截，原样保留 Range
	pubMod := newTestInject(t, "console.log('pub');", nil)
	var sawRange string
	upstreamRange := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		sawRange = r.Header.Get("Range")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusPartialContent)
		_, err := w.Write([]byte("<html>"))
		return err
	})
	for _, accept := range []string{"", "*/*"} {
		sawRange = ""
		recR := httptest.NewRecorder()
		reqR := httptest.NewRequest(http.MethodGet, "https://app.example.test/download", nil)
		if accept != "" {
			reqR.Header.Set("Accept", accept)
		}
		reqR.Header.Set("Range", "bytes=0-5")
		if err := pubMod.ServeHTTP(recR, reqR, upstreamRange); err != nil {
			t.Fatal(err)
		}
		if sawRange != "bytes=0-5" || recR.Code != http.StatusPartialContent {
			t.Fatalf("Accept=%q with Range should pass through untouched, sawRange=%q code=%d", accept, sawRange, recR.Code)
		}
	}

	// 4. 多成员 gzip（两个拼接的 gzip 成员）：解压、注入并重压缩输出有效 gzip
	var multiGz bytes.Buffer
	for _, part := range []string{"<html><body><p>part1</p>", "<p>part2</p></body></html>"} {
		gw := gzip.NewWriter(&multiGz)
		_, _ = gw.Write([]byte(part))
		_ = gw.Close()
	}
	recMulti := httptest.NewRecorder()
	reqMulti := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	reqMulti.Header.Set("Accept", "text/html")
	upstreamMulti := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(multiGz.Bytes())
		return err
	})
	if err := pubMod.ServeHTTP(recMulti, reqMulti, upstreamMulti); err != nil {
		t.Fatal(err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(recMulti.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid multi-member gzip output: %v", err)
	}
	plainOut, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantTag := `<script src="/_wharf/inject.js?v=` + pubMod.scriptHash + `" defer data-wharf-sso="none"></script>`
	if !strings.Contains(string(plainOut), "<p>part1</p><p>part2</p>"+wantTag+"</body></html>") {
		t.Fatalf("multi-member gzip output unexpected: %q", string(plainOut))
	}
}

func TestInjectGlobalBufferConcurrencyLimitPassthrough(t *testing.T) {
	m := newTestInject(t, "console.log('conc');", nil)
	htmlBody := "<html><body><p>payload</p></body></html>"

	entered := make(chan struct{}, maxConcurrentInjectBuffers)
	release := make(chan struct{})
	var bufferedCount atomic.Int32

	slowUpstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>"))
		if bufferedCount.Add(1) <= maxConcurrentInjectBuffers {
			entered <- struct{}{}
			<-release
		}
		_, err := w.Write([]byte("<p>payload</p></body></html>"))
		return err
	})

	var wg sync.WaitGroup
	recs := make([]*httptest.ResponseRecorder, maxConcurrentInjectBuffers)
	for i := 0; i < maxConcurrentInjectBuffers; i++ {
		recs[i] = httptest.NewRecorder()
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
			req.Header.Set("Accept", "text/html")
			if err := m.ServeHTTP(recs[idx], req, slowUpstream); err != nil {
				t.Errorf("worker %d err: %v", idx, err)
			}
		}(i)
	}

	// 等待 4 个并发缓冲槽全部占满
	for i := 0; i < maxConcurrentInjectBuffers; i++ {
		<-entered
	}

	// 第 5 个并发请求超出上限：直接透传不注入，且返回完整原文
	rec5 := httptest.NewRecorder()
	req5 := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	req5.Header.Set("Accept", "text/html")
	fastUpstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(htmlBody))
		return err
	})
	if err := m.ServeHTTP(rec5, req5, fastUpstream); err != nil {
		t.Fatal(err)
	}
	if rec5.Code != http.StatusOK || rec5.Body.String() != htmlBody {
		t.Fatalf("5th concurrent request should passthrough intact, got %d %q", rec5.Code, rec5.Body.String())
	}

	// 放行前 4 个请求：应全部正常注入且释放全部槽位
	close(release)
	wg.Wait()
	for i, rec := range recs {
		if !strings.Contains(rec.Body.String(), "/_wharf/inject.js?v="+m.scriptHash) {
			t.Fatalf("worker %d missing injection: %q", i, rec.Body.String())
		}
	}
	if len(injectBufSem) != 0 {
		t.Fatalf("semaphore leaked: %d slots still held", len(injectBufSem))
	}

	// 释放后新请求恢复正常注入
	rec6 := httptest.NewRecorder()
	req6 := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	req6.Header.Set("Accept", "text/html")
	if err := m.ServeHTTP(rec6, req6, fastUpstream); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec6.Body.String(), "/_wharf/inject.js?v="+m.scriptHash) {
		t.Fatalf("request after release should inject normally, got %q", rec6.Body.String())
	}
}

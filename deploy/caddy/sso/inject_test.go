package sso

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func newTestInject(t *testing.T, js string, mutate func(*Inject)) *Inject {
	t.Helper()
	m := &Inject{
		ScriptBase64: base64.RawURLEncoding.EncodeToString([]byte(js)),
	}
	if mutate != nil {
		mutate(m)
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision inject: %v", err)
	}
	t.Cleanup(func() { _ = m.Cleanup() })
	return m
}

func TestInjectCaddyfileAndScriptEndpoint(t *testing.T) {
	js := "console.log('wharf-inject');\n"
	b64 := base64.RawURLEncoding.EncodeToString([]byte(js))
	d := caddyfile.NewTestDispenser(fmt.Sprintf(`wharf_inject {
		script_base64 %s
		paths /login /admin
	}`, b64))
	var m Inject
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() { _ = m.Cleanup() })

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		t.Error("脚本端点不应穿透到上游")
		return nil
	})

	// 命中哈希版本：长期公开缓存
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	if err := m.ServeHTTP(rec, req, next); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != js {
		t.Fatalf("script response: %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("expected immutable cache-control, got %q", cc)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(len(js)) {
		t.Fatalf("unexpected content-length: %q", rec.Header().Get("Content-Length"))
	}

	// If-None-Match 命中返回 304
	rec304 := httptest.NewRecorder()
	req304 := httptest.NewRequest(http.MethodGet, "https://app.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	req304.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	if err := m.ServeHTTP(rec304, req304, next); err != nil {
		t.Fatal(err)
	}
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("expected 304, got %d len=%d", rec304.Code, rec304.Body.Len())
	}

	// HEAD 返回头不带 body
	recHead := httptest.NewRecorder()
	reqHead := httptest.NewRequest(http.MethodHead, "https://app.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	if err := m.ServeHTTP(recHead, reqHead, next); err != nil {
		t.Fatal(err)
	}
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("expected HEAD 200 empty, got %d len=%d", recHead.Code, recHead.Body.Len())
	}

	// POST 返回 405
	recPost := httptest.NewRecorder()
	reqPost := httptest.NewRequest(http.MethodPost, "https://app.example.test/_wharf/inject.js", nil)
	if err := m.ServeHTTP(recPost, reqPost, next); err != nil {
		t.Fatal(err)
	}
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recPost.Code)
	}
}

func TestInjectHTMLStatesPathsAndContentLength(t *testing.T) {
	m := newTestInject(t, "window.__ok = 1;", func(in *Inject) {
		in.Paths = []string{"/login", "/management.html"}
	})
	htmlBody := `<html><body><script>const x = "</body>";</script><p>hi</p></BODY></html>`
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(htmlBody)))
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(htmlBody))
		return err
	})

	// 1. 不同 wharf_sso cookie -> data-wharf-sso="ok|fail|none"
	for _, tc := range []struct {
		cookie string
		want   string
	}{
		{"", "none"},
		{"wharf_sso=1", "ok"},
		{"wharf_sso=fail", "fail"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test/login/oauth", nil)
		req.Header.Set("Accept", "text/html")
		if tc.cookie != "" {
			req.Header.Set("Cookie", tc.cookie)
		}
		if err := m.ServeHTTP(rec, req, upstream); err != nil {
			t.Fatal(err)
		}
		expectedTag := fmt.Sprintf(`<script src="/_wharf/inject.js?v=%s" defer data-wharf-sso="%s"></script>`, m.scriptHash, tc.want)
		body := rec.Body.String()
		if !strings.Contains(body, expectedTag+"</BODY>") {
			t.Fatalf("cookie=%q expected tag before last </BODY>, got %q", tc.cookie, body)
		}
		// 不应插入到字符串字面量里的第一个 </body> 前
		if !strings.Contains(body, `const x = "</body>";`) {
			t.Fatalf("corrupted inline string: %q", body)
		}
		if rec.Header().Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Fatalf("content-length mismatch: header=%s actual=%d", rec.Header().Get("Content-Length"), len(body))
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Cookie") {
			t.Fatalf("expected Vary: Cookie, got %v", rec.Header().Values("Vary"))
		}
	}

	// 2. 路径前缀不匹配时不注入（首页、文章页、/login2、/_wharf/login）
	for _, p := range []string{"/", "/posts/hello", "/login2", "/_wharf/login"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test"+p, nil)
		req.Header.Set("Accept", "text/html")
		if err := m.ServeHTTP(rec, req, upstream); err != nil {
			t.Fatal(err)
		}
		if rec.Body.String() != htmlBody {
			t.Fatalf("path %s should not be injected, got %q", p, rec.Body.String())
		}
	}
}

func TestInjectAuthOnlyAndSSOIntegration(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pubB64 := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	now := int64(1700000000)
	validJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", now-10, now+300)

	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("wharf_gate_rt")
		if err != nil || c.Value != "good-rt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Add("Set-Cookie", "wharf_gate="+validJWT+"; Path=/; HttpOnly; Secure")
		w.Header().Set("X-Wharf-User", "admin")
		w.WriteHeader(http.StatusOK)
	}))
	defer core.Close()

	m := newTestInject(t, "console.log('admin');", func(in *Inject) {
		in.AuthOnly = true
		in.PublicKey = pubB64
		in.Core = core.URL
		in.now = func() time.Time { return time.Unix(now, 0) }
	})

	htmlBody := "<html><body>ok</body></html>"
	var sawUpstreamCookie string
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		sawUpstreamCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(htmlBody))
		return err
	})

	// 1. 未登录访问脚本地址 -> 404 且禁止共享缓存
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	if err := m.ServeHTTP(rec, req, upstream); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unauthenticated script must return 404, got %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("404 script must forbid shared cache, got %q", cc)
	}

	// 2. 未登录访问页面 -> 不注入，但禁止共享缓存
	recAnon := httptest.NewRecorder()
	reqAnon := httptest.NewRequest(http.MethodGet, "https://blog.example.test/", nil)
	reqAnon.Header.Set("Accept", "text/html")
	if err := m.ServeHTTP(recAnon, reqAnon, upstream); err != nil {
		t.Fatal(err)
	}
	if recAnon.Body.String() != htmlBody {
		t.Fatalf("unauthenticated HTML must not be injected, got %q", recAnon.Body.String())
	}
	if cc := recAnon.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("auth_only HTML must forbid shared cache, got %q", cc)
	}

	// 3. 持有效 wharf_gate 访问脚本和页面 -> 200 且禁止共享缓存，并剥离门禁 cookie
	recJS := httptest.NewRecorder()
	reqJS := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js?v="+m.scriptHash, nil)
	reqJS.Header.Set("Cookie", "wharf_gate="+validJWT)
	if err := m.ServeHTTP(recJS, reqJS, upstream); err != nil {
		t.Fatal(err)
	}
	if recJS.Code != http.StatusOK || recJS.Body.String() != "console.log('admin');" {
		t.Fatalf("authenticated script failed: %d %q", recJS.Code, recJS.Body.String())
	}
	if cc := recJS.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("auth_only script must forbid shared cache, got %q", cc)
	}

	recHTML := httptest.NewRecorder()
	reqHTML := httptest.NewRequest(http.MethodGet, "https://blog.example.test/", nil)
	reqHTML.Header.Set("Accept", "text/html")
	reqHTML.Header.Set("Cookie", "wharf_gate="+validJWT+"; wharf_sso=1; app=1")
	if err := m.ServeHTTP(recHTML, reqHTML, upstream); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recHTML.Body.String(), `data-wharf-sso="ok"`) {
		t.Fatalf("authenticated HTML missing injection: %q", recHTML.Body.String())
	}
	if cc := recHTML.Header().Get("Cache-Control"); !strings.Contains(cc, "private") || !strings.Contains(cc, "no-store") {
		t.Fatalf("injected auth_only HTML must forbid shared cache, got %q", cc)
	}
	if sawUpstreamCookie != "app=1" {
		t.Fatalf("gate cookies leaked to upstream: %q", sawUpstreamCookie)
	}

	// 4. 仅持有效 wharf_gate_rt（静默续签） -> 注入并透传 Set-Cookie
	recRT := httptest.NewRecorder()
	reqRT := httptest.NewRequest(http.MethodGet, "https://blog.example.test/", nil)
	reqRT.Header.Set("Accept", "text/html")
	reqRT.Header.Set("Cookie", "wharf_gate_rt=good-rt")
	if err := m.ServeHTTP(recRT, reqRT, upstream); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recRT.Body.String(), "/_wharf/inject.js?v=") {
		t.Fatalf("refresh-authenticated HTML missing injection: %q", recRT.Body.String())
	}
	if len(recRT.Header().Values("Set-Cookie")) == 0 {
		t.Fatal("expected Set-Cookie from gate refresh")
	}

	// 5. 串联在 public SSO 之后（SSO 已 stripCookies）：仍可读到 wharf_sso 与 wharf_gate
	ssoMod := &SSO{Public: true, PublicKey: pubB64, Core: core.URL, Login: "https://core.example.test"}
	if err := ssoMod.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	chain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return m.ServeHTTP(w, r, upstream)
	})
	recChain := httptest.NewRecorder()
	reqChain := httptest.NewRequest(http.MethodGet, "https://blog.example.test/", nil)
	reqChain.Header.Set("Accept", "text/html")
	reqChain.Header.Set("Cookie", "wharf_gate="+validJWT+"; wharf_sso=fail; app=2")
	if err := ssoMod.ServeHTTP(recChain, reqChain, chain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(recChain.Body.String(), `data-wharf-sso="fail"`) {
		t.Fatalf("chained public SSO + auth_only inject failed: %q", recChain.Body.String())
	}

	// 6. 私有门禁站未登录访问 /_wharf/inject.js 应被门禁拦截（不泄露脚本）
	privSSO := &SSO{Public: false, PublicKey: pubB64, Core: core.URL, Login: "https://core.example.test"}
	if err := privSSO.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	privInject := newTestInject(t, "console.log('secret-ui');", func(in *Inject) {
		in.PrivateCache = true
	})
	privChain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return privInject.ServeHTTP(w, r, upstream)
	})
	recPrivDeny := httptest.NewRecorder()
	reqPrivDeny := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js", nil)
	if err := privSSO.ServeHTTP(recPrivDeny, reqPrivDeny, privChain); err != nil {
		t.Fatal(err)
	}
	if recPrivDeny.Code != http.StatusUnauthorized {
		t.Fatalf("private SSO must block unauthenticated inject.js, got %d", recPrivDeny.Code)
	}
	liveNow := time.Now().Unix()
	liveJWT := tokenAt(key, "EdDSA", "wharf", "blog.example.test", liveNow-10, liveNow+300)
	recPrivOK := httptest.NewRecorder()
	reqPrivOK := httptest.NewRequest(http.MethodGet, "https://blog.example.test/_wharf/inject.js?v="+privInject.scriptHash, nil)
	reqPrivOK.Header.Set("Cookie", "wharf_gate="+liveJWT)
	if err := privSSO.ServeHTTP(recPrivOK, reqPrivOK, privChain); err != nil {
		t.Fatal(err)
	}
	if recPrivOK.Code != http.StatusOK || !strings.HasPrefix(recPrivOK.Header().Get("Cache-Control"), "private,") {
		t.Fatalf("private SSO authenticated inject.js failed: %d %q", recPrivOK.Code, recPrivOK.Header().Get("Cache-Control"))
	}
}

func TestInjectRangeCompressionAndETag304(t *testing.T) {
	m := newTestInject(t, "console.log('v1');", nil)
	htmlBody := "<!doctype html><html><body><h1>Hi</h1></body></html>"

	// 1. Range 剥离（HTML 请求）与视频 Range 保留
	var sawRange, sawAE string
	upstreamPlain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		sawRange = r.Header.Get("Range")
		sawAE = r.Header.Get("Accept-Encoding")
		if r.Header.Get("If-None-Match") == `"orig-etag"` {
			w.Header().Set("ETag", `"orig-etag"`)
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("ETag", `"orig-etag"`)
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(htmlBody))
		return err
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Range", "bytes=0-15")
	req.Header.Set("Accept-Encoding", "br, gzip, zstd")
	req.Header.Set("Cookie", "wharf_sso=1")
	if err := m.ServeHTTP(rec, req, upstreamPlain); err != nil {
		t.Fatal(err)
	}
	if sawRange != "" {
		t.Fatalf("Range was not stripped: %q", sawRange)
	}
	if sawAE != "gzip" {
		t.Fatalf("Accept-Encoding should filter br/zstd, got %q", sawAE)
	}
	gotETag := rec.Header().Get("ETag")
	if !strings.Contains(gotETag, m.scriptHash+"-ok") {
		t.Fatalf("ETag missing script hash and sso state: %q", gotETag)
	}

	// 同脚本同状态带改写后的 If-None-Match -> 上游回 304，客户端收到 304 + 改写后 ETag
	rec304 := httptest.NewRecorder()
	req304 := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	req304.Header.Set("Accept", "text/html")
	req304.Header.Set("Cookie", "wharf_sso=1")
	req304.Header.Set("If-None-Match", gotETag)
	if err := m.ServeHTTP(rec304, req304, upstreamPlain); err != nil {
		t.Fatal(err)
	}
	if rec304.Code != http.StatusNotModified || rec304.Header().Get("ETag") != gotETag {
		t.Fatalf("expected 304 with %q, got %d %q", gotETag, rec304.Code, rec304.Header().Get("ETag"))
	}

	// sso 状态变化（ok -> fail）时旧 ETag 不再命中 304，返回新 200
	recChanged := httptest.NewRecorder()
	reqChanged := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	reqChanged.Header.Set("Accept", "text/html")
	reqChanged.Header.Set("Cookie", "wharf_sso=fail")
	reqChanged.Header.Set("If-None-Match", gotETag)
	if err := m.ServeHTTP(recChanged, reqChanged, upstreamPlain); err != nil {
		t.Fatal(err)
	}
	if recChanged.Code != http.StatusOK || !strings.Contains(recChanged.Body.String(), `data-wharf-sso="fail"`) {
		t.Fatalf("expected fresh 200 on sso state change, got %d %q", recChanged.Code, recChanged.Body.String())
	}

	// 视频 Range 请求保留 Range
	recVideo := httptest.NewRecorder()
	reqVideo := httptest.NewRequest(http.MethodGet, "https://app.example.test/movie.mp4", nil)
	reqVideo.Header.Set("Sec-Fetch-Dest", "video")
	reqVideo.Header.Set("Range", "bytes=0-100")
	if err := m.ServeHTTP(recVideo, reqVideo, upstreamPlain); err != nil {
		t.Fatal(err)
	}
	if sawRange != "bytes=0-100" {
		t.Fatalf("video Range should be preserved, got %q", sawRange)
	}

	// 2. gzip 压缩响应：解压注入后再压缩，Content-Length 精确
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(htmlBody))
	_ = gw.Close()
	upstreamGzip := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(gzBuf.Len()))
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(gzBuf.Bytes())
		return err
	})
	recGz := httptest.NewRecorder()
	reqGz := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	reqGz.Header.Set("Accept", "text/html")
	reqGz.Header.Set("Accept-Encoding", "gzip")
	if err := m.ServeHTTP(recGz, reqGz, upstreamGzip); err != nil {
		t.Fatal(err)
	}
	if recGz.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", recGz.Header().Get("Content-Encoding"))
	}
	if recGz.Header().Get("Content-Length") != strconv.Itoa(recGz.Body.Len()) {
		t.Fatalf("gzip Content-Length mismatch: header=%s actual=%d", recGz.Header().Get("Content-Length"), recGz.Body.Len())
	}
	gr, err := gzip.NewReader(bytes.NewReader(recGz.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid gzip output: %v", err)
	}
	plainOut, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || !strings.Contains(string(plainOut), "/_wharf/inject.js?v=") {
		t.Fatalf("decompressed gzip missing injection: err=%v body=%q", err, string(plainOut))
	}

	// 3. deflate (zlib) 压缩响应
	var zlBuf bytes.Buffer
	zw := zlib.NewWriter(&zlBuf)
	_, _ = zw.Write([]byte(htmlBody))
	_ = zw.Close()
	upstreamDeflate := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "deflate")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(zlBuf.Bytes())
		return err
	})
	recZl := httptest.NewRecorder()
	reqZl := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	reqZl.Header.Set("Accept", "text/html")
	if err := m.ServeHTTP(recZl, reqZl, upstreamDeflate); err != nil {
		t.Fatal(err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(recZl.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid deflate output: %v", err)
	}
	zlOut, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || !strings.Contains(string(zlOut), "/_wharf/inject.js?v=") {
		t.Fatalf("decompressed deflate missing injection: err=%v body=%q", err, string(zlOut))
	}
}

type flushRecorder struct {
	*httptest.ResponseRecorder
	flushes int
}

func (f *flushRecorder) Flush() {
	f.flushes++
	f.ResponseRecorder.Flush()
}

func TestInjectUntouchedBoundariesAnd16MBLimit(t *testing.T) {
	m := newTestInject(t, "console.log('x');", nil)
	fullHTML := "<html><body>hello</body></html>"

	// 1. SSE：透传且 Flush 立即直达
	sseRec := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	sseReq := httptest.NewRequest(http.MethodGet, "https://app.example.test/events", nil)
	sseUpstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: </body>\n\n"))
		w.(http.Flusher).Flush()
		return nil
	})
	if err := m.ServeHTTP(sseRec, sseReq, sseUpstream); err != nil {
		t.Fatal(err)
	}
	if sseRec.flushes != 1 || sseRec.Body.String() != "data: </body>\n\n" {
		t.Fatalf("SSE touched or not flushed: flushes=%d body=%q", sseRec.flushes, sseRec.Body.String())
	}

	// 2. 流式 HTML（X-Accel-Buffering: no）：透传且 Flush 立即直达
	streamRec := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	streamReq := httptest.NewRequest(http.MethodGet, "https://app.example.test/stream", nil)
	streamReq.Header.Set("Accept", "text/html")
	streamUpstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fullHTML))
		w.(http.Flusher).Flush()
		return nil
	})
	if err := m.ServeHTTP(streamRec, streamReq, streamUpstream); err != nil {
		t.Fatal(err)
	}
	if streamRec.flushes != 1 || streamRec.Body.String() != fullHTML {
		t.Fatalf("streaming HTML touched: flushes=%d body=%q", streamRec.flushes, streamRec.Body.String())
	}

	// 3. 下载（Content-Disposition: attachment）不动
	dlRec := httptest.NewRecorder()
	dlReq := httptest.NewRequest(http.MethodGet, "https://app.example.test/export.html", nil)
	dlReq.Header.Set("Accept", "text/html")
	dlUpstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Disposition", `attachment; filename="export.html"`)
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(fullHTML))
		return err
	})
	if err := m.ServeHTTP(dlRec, dlReq, dlUpstream); err != nil {
		t.Fatal(err)
	}
	if dlRec.Body.String() != fullHTML {
		t.Fatalf("attachment download touched: %q", dlRec.Body.String())
	}

	// 4. 非 200（404/302/206/500）不动
	for _, code := range []int{http.StatusPartialContent, http.StatusFound, http.StatusNotFound, http.StatusInternalServerError} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
		req.Header.Set("Accept", "text/html")
		up := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(code)
			_, err := w.Write([]byte(fullHTML))
			return err
		})
		if err := m.ServeHTTP(rec, req, up); err != nil {
			t.Fatal(err)
		}
		if rec.Code != code || rec.Body.String() != fullHTML {
			t.Fatalf("status %d touched: code=%d body=%q", code, rec.Code, rec.Body.String())
		}
	}

	// 5. 非 HTML（application/json）与局部 HTML 片段（无 </body>）与不支持的 Content-Encoding（br）不动
	for _, tc := range []struct {
		ct, enc, body string
	}{
		{"application/json", "", `{"html":"</body>"}`},
		{"text/html", "", "<div>fragment without closing body</div>"},
		{"text/html", "br", fullHTML},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
		up := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.Header().Set("Content-Type", tc.ct)
			if tc.enc != "" {
				w.Header().Set("Content-Encoding", tc.enc)
			}
			w.WriteHeader(http.StatusOK)
			_, err := w.Write([]byte(tc.body))
			return err
		})
		if err := m.ServeHTTP(rec, req, up); err != nil {
			t.Fatal(err)
		}
		if rec.Body.String() != tc.body {
			t.Fatalf("ct=%q enc=%q should be untouched, got %q", tc.ct, tc.enc, rec.Body.String())
		}
	}

	// 6. HEAD 请求不动
	headRec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "https://app.example.test/", nil)
	headReq.Header.Set("Accept", "text/html")
	headUp := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(fullHTML)))
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err := m.ServeHTTP(headRec, headReq, headUp); err != nil {
		t.Fatal(err)
	}
	if headRec.Header().Get("Content-Length") != strconv.Itoa(len(fullHTML)) || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD modified: cl=%q len=%d", headRec.Header().Get("Content-Length"), headRec.Body.Len())
	}

	// 7. 16 MB 缓冲上限：默认上限为 16 MB，超限（分块无 Content-Length）原样透传
	if m.MaxBytes != 16<<20 {
		t.Fatalf("default max bytes must be 16 MB, got %d", m.MaxBytes)
	}
	prefix := "<html><body>"
	suffix := "</body></html>"
	padLen := (16 << 20) - len(prefix) - len(suffix) + 1
	bigChunk := bytes.Repeat([]byte("a"), 1<<20)
	overRec := httptest.NewRecorder()
	overReq := httptest.NewRequest(http.MethodGet, "https://app.example.test/big", nil)
	overReq.Header.Set("Accept", "text/html")
	overUp := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(prefix)); err != nil {
			return err
		}
		rem := padLen
		for rem > 0 {
			n := len(bigChunk)
			if rem < n {
				n = rem
			}
			if _, err := w.Write(bigChunk[:n]); err != nil {
				return err
			}
			rem -= n
		}
		_, err := w.Write([]byte(suffix))
		return err
	})
	if err := m.ServeHTTP(overRec, overReq, overUp); err != nil {
		t.Fatal(err)
	}
	wantLen := len(prefix) + padLen + len(suffix)
	if overRec.Body.Len() != wantLen {
		t.Fatalf("over-16MB length changed: got %d want %d", overRec.Body.Len(), wantLen)
	}
	tail := overRec.Body.Bytes()[wantLen-len(suffix):]
	if string(tail) != suffix {
		t.Fatalf("over-16MB body was modified at tail: %q", string(tail))
	}

	// 8. 压缩炸弹保护：压缩体很小但解压超限 -> 原样透传原压缩字节
	smallLimit := newTestInject(t, "console.log('x');", func(in *Inject) {
		in.MaxBytes = 1024
	})
	var bombBuf bytes.Buffer
	bw := gzip.NewWriter(&bombBuf)
	_, _ = bw.Write([]byte("<html><body>"))
	_, _ = bw.Write(bytes.Repeat([]byte("x"), 4096))
	_, _ = bw.Write([]byte("</body></html>"))
	_ = bw.Close()
	bombRec := httptest.NewRecorder()
	bombReq := httptest.NewRequest(http.MethodGet, "https://app.example.test/bomb", nil)
	bombReq.Header.Set("Accept", "text/html")
	bombUp := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(bombBuf.Bytes())
		return err
	})
	if err := smallLimit.ServeHTTP(bombRec, bombReq, bombUp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bombRec.Body.Bytes(), bombBuf.Bytes()) {
		t.Fatal("decompressed-limit overflow should pass original compressed bytes untouched")
	}
}

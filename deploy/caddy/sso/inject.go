package sso

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	injectScriptPath      = "/_wharf/inject.js"
	defaultInjectMaxBytes = 16 << 20
	injectTotalBytes      = 64 << 20
	injectETagMarkerS     = "-wharf-s-"
	injectETagMarkerW     = "-wharf-w-"
)

// byteBudget 按实际缓冲的字节数限制总量。小页面即使遇到慢客户端也只占很少额度，
// 不会像按请求数限制那样被几条慢连接占满。
type byteBudget struct {
	limit int64
	used  atomic.Int64
}

func (b *byteBudget) reserve(n int) bool {
	if b.used.Add(int64(n)) > b.limit {
		b.used.Add(-int64(n))
		return false
	}
	return true
}

func (b *byteBudget) release(n int) { b.used.Add(-int64(n)) }

var (
	injectBudget = &byteBudget{limit: injectTotalBytes}
	// 解压和压缩只做计算、不等网络，同时最多 4 个，限制解压后的瞬时内存。
	injectCodecSem = make(chan struct{}, 4)
)

func init() {
	caddy.RegisterModule(Inject{})
	httpcaddyfile.RegisterHandlerDirective("wharf_inject", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var m Inject
		return &m, m.UnmarshalCaddyfile(h.Dispenser)
	})
}

// Inject 在符合条件的 HTML 响应尾部注入同域外链脚本，并直接托管 /_wharf/inject.js。
type Inject struct {
	ScriptBase64       string         `json:"script_base64"`
	Paths              []string       `json:"paths,omitempty"`
	AuthOnly           bool           `json:"auth_only,omitempty"`
	PrivateCache       bool           `json:"private_cache,omitempty"`
	PublicKey          string         `json:"public_key,omitempty"`
	PrevPublicKey      string         `json:"prev_public_key,omitempty"`
	Core               string         `json:"core,omitempty"`
	RevocationKey      string         `json:"revocation_key,omitempty"`
	RevocationInterval caddy.Duration `json:"revocation_interval,omitempty"`
	MaxBytes           int            `json:"max_bytes,omitempty"`

	scriptBytes      []byte
	scriptHash       string
	scriptETag       string
	cleanPaths       []string
	key              ed25519.PublicKey
	prevKey          ed25519.PublicKey
	client           *http.Client
	revocationSource revocationSource
	revocations      *revocationPoll
	mu               sync.Mutex
	cache            map[[32]byte]*refreshResult
	now              func() time.Time
	budget           *byteBudget
}

func (Inject) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.wharf_inject",
		New: func() caddy.Module { return new(Inject) },
	}
}

func parseOptBool(d *caddyfile.Dispenser, name string) (bool, error) {
	if !d.NextArg() {
		return true, nil
	}
	var val bool
	switch d.Val() {
	case "on", "true":
		val = true
	case "off", "false":
		val = false
	default:
		return false, d.Errf("wharf_inject: %s 参数不对 %q", name, d.Val())
	}
	if d.NextArg() {
		return false, d.ArgErr()
	}
	return val, nil
}

func (m *Inject) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "script_base64":
				if !d.Args(&m.ScriptBase64) {
					return d.ArgErr()
				}
			case "paths":
				m.Paths = append(m.Paths, d.RemainingArgs()...)
			case "auth_only":
				v, err := parseOptBool(d, "auth_only")
				if err != nil {
					return err
				}
				m.AuthOnly = v
			case "private_cache":
				v, err := parseOptBool(d, "private_cache")
				if err != nil {
					return err
				}
				m.PrivateCache = v
			case "public_key":
				if !d.Args(&m.PublicKey) {
					return d.ArgErr()
				}
			case "prev_public_key":
				if !d.Args(&m.PrevPublicKey) {
					return d.ArgErr()
				}
			case "core":
				if !d.Args(&m.Core) {
					return d.ArgErr()
				}
			case "revocation_key":
				if !d.AllArgs(&m.RevocationKey) {
					return d.ArgErr()
				}
			case "revocation_interval":
				var value string
				if !d.AllArgs(&value) {
					return d.ArgErr()
				}
				interval, err := caddy.ParseDuration(value)
				if err != nil || interval < time.Second {
					return d.Err("wharf_inject: revocation_interval 至少为 1 秒")
				}
				m.RevocationInterval = caddy.Duration(interval)
			case "max_bytes":
				var value string
				if !d.Args(&value) {
					return d.ArgErr()
				}
				n, err := strconv.Atoi(value)
				if err != nil || n <= 0 {
					return d.Errf("wharf_inject: max_bytes 参数不对 %q", value)
				}
				m.MaxBytes = n
			default:
				return d.Errf("wharf_inject: 未知选项 %q", d.Val())
			}
		}
	}
	if strings.TrimSpace(m.ScriptBase64) == "" {
		return d.Err("wharf_inject: 缺少 script_base64")
	}
	return nil
}

func (m *Inject) Provision(_ caddy.Context) error {
	raw := strings.TrimSpace(m.ScriptBase64)
	if raw == "" {
		return errors.New("wharf_inject: script_base64 不能为空")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) == 0 {
		return errors.New("wharf_inject: script_base64 无效或为空")
	}
	sum := sha256.Sum256(decoded)
	m.scriptBytes = decoded
	m.scriptHash = hex.EncodeToString(sum[:6])
	m.scriptETag = fmt.Sprintf(`"%s"`, m.scriptHash)
	if m.MaxBytes <= 0 {
		m.MaxBytes = defaultInjectMaxBytes
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.budget == nil {
		m.budget = injectBudget
	}

	m.cleanPaths = nil
	for _, p := range m.Paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("wharf_inject: 无效路径前缀 %q", p)
		}
		cp := path.Clean(p)
		if isWharfPath(cp) {
			return fmt.Errorf("wharf_inject: 路径前缀不能指向 /_wharf：%q", p)
		}
		m.cleanPaths = append(m.cleanPaths, cp)
	}

	if m.AuthOnly {
		key, err := base64.StdEncoding.DecodeString(m.PublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return errors.New("wharf_inject: auth_only 需要有效的门禁公钥")
		}
		m.key = key
		if m.PrevPublicKey != "" {
			prev, err := base64.StdEncoding.DecodeString(m.PrevPublicKey)
			if err != nil || len(prev) != ed25519.PublicKeySize {
				return errors.New("wharf_inject: 旧门禁公钥无效")
			}
			m.prevKey = prev
		}
		if strings.TrimSpace(m.Core) != "" {
			u, err := url.Parse(m.Core)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return errors.New("wharf_inject: core 地址无效")
			}
		}
		m.client = &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		m.cache = make(map[[32]byte]*refreshResult)
		if m.RevocationKey != "" && strings.TrimSpace(m.Core) != "" {
			src, poll, err := startRevocationPoll(m.Core, m.RevocationKey, m.RevocationInterval, m.client)
			if err != nil {
				return err
			}
			m.revocationSource = src
			m.revocations = poll
		}
	}
	return nil
}

func (m *Inject) Cleanup() error {
	if m.revocations == nil {
		return nil
	}
	_, err := revocationPolls.Delete(m.revocationSource)
	return err
}

func (m *Inject) verifyAccess(token, host string, now int64) (string, bool) {
	if token == "" || len(m.key) == 0 {
		return "", false
	}
	user, issued, ok := verify(m.key, token, host, now)
	if !ok && len(m.prevKey) > 0 {
		user, issued, ok = verify(m.prevKey, token, host, now)
	}
	return user, ok && issued > m.revocations.cutoff(user)
}

func (m *Inject) refreshAllowed(result *refreshResult, host string, now int64) bool {
	if m.revocations.cutoff(result.header.Get("X-Wharf-User")) == 0 {
		return true
	}
	for _, cookie := range (&http.Response{Header: result.header}).Cookies() {
		if cookie.Name == "wharf_gate" {
			_, ok := m.verifyAccess(cookie.Value, host, now)
			return ok
		}
	}
	return false
}

func (m *Inject) refreshGate(r *http.Request, token string) *refreshResult {
	key := refreshCacheKey(r, token)
	m.mu.Lock()
	if old := m.cache[key]; old != nil && (old.until.IsZero() || m.now().Before(old.until)) {
		m.mu.Unlock()
		return waitRefresh(r.Context(), old)
	}
	now := m.now()
	for k, v := range m.cache {
		if !v.until.IsZero() && now.After(v.until) {
			delete(m.cache, k)
		}
	}
	result := &refreshResult{done: make(chan struct{})}
	cached := len(m.cache) < 1000
	if cached {
		m.cache[key] = result
	}
	m.mu.Unlock()
	go m.fetchRefresh(r.Clone(context.Background()), token, key, cached, result)
	return waitRefresh(r.Context(), result)
}

func (m *Inject) fetchRefresh(r *http.Request, token string, key [32]byte, cached bool, result *refreshResult) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(m.Core, "/")+"/gate/refresh", nil)
	if err == nil {
		req.AddCookie(&http.Cookie{Name: "wharf_gate_rt", Value: token})
		req.Header.Set("X-Forwarded-Host", r.Host)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		req.Header.Set("X-Forwarded-Proto", scheme)
		req.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
		req.Header.Set("X-Forwarded-Method", r.Method)
		// 静默续签不带 text/html，避免控制面返回 302 干扰公开页或脚本端点。
		req.Header.Set("Accept", "*/*")
		var resp *http.Response
		resp, err = m.client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			result.status, result.header = resp.StatusCode, resp.Header.Clone()
			result.body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		}
	}
	if err != nil {
		result.status = http.StatusBadGateway
		result.header = nil
		result.body = nil
	}
	m.mu.Lock()
	result.until = m.now().Add(30 * time.Second)
	if cached && result.status != http.StatusOK {
		delete(m.cache, key)
	}
	close(result.done)
	m.mu.Unlock()
}

func (m *Inject) checkGateAuth(w http.ResponseWriter, r *http.Request, ctxState *ssoContext) (bool, string) {
	if ctxState == nil {
		return false, ""
	}
	if ctxState.authenticated {
		return true, ctxState.marker
	}
	return m.verifyGateTokens(w, r, ctxState.access, ctxState.refresh, ctxState.marker)
}

func (m *Inject) verifyGateTokens(w http.ResponseWriter, r *http.Request, access, refresh, marker string) (bool, string) {
	host := requestHost(r)
	now := m.now().Unix()
	if _, ok := m.verifyAccess(access, host, now); ok {
		return true, marker
	}
	if refresh == "" || strings.TrimSpace(m.Core) == "" {
		return false, marker
	}
	result := m.refreshGate(r, refresh)
	if result.status == http.StatusOK && !m.refreshAllowed(result, host, now) {
		key := refreshCacheKey(r, refresh)
		m.mu.Lock()
		if m.cache[key] == result {
			delete(m.cache, key)
		}
		m.mu.Unlock()
		return false, marker
	}
	if result.status != http.StatusOK {
		return false, marker
	}
	for _, cookie := range result.header.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", cookie)
	}
	tmp := &ssoContext{marker: marker}
	updateMarkerFromRefresh(tmp, result.header)
	return true, tmp.marker
}

func (m *Inject) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	clean, _, ok := normalizeRequestPath(r)
	ctxState := getSSOContext(r)
	if m.AuthOnly {
		// 仅对由 wharf_sso 放行至控制面 @wharf_site 的 /_wharf/login 保留门禁 Cookie；
		// 其余所有可能转发到源站的请求（含路径规范化失败、非匹配路径、非 GET、XHR、静态资源、WebSocket、SSE 等）
		// 在入口无条件剥离并缓存凭据，后续验签只读缓存值。
		if ctxState == nil {
			marker := ""
			if c, err := r.Cookie("wharf_sso"); err == nil {
				marker = c.Value
			}
			access, refresh := stripCookies(r)
			ctxState = &ssoContext{
				marker:  marker,
				access:  access,
				refresh: refresh,
			}
		} else if ctxState.siteEndpoint && (!ok || clean != "/_wharf/login") {
			stripCookies(r)
		}
	}
	if !ok {
		return next.ServeHTTP(w, r)
	}
	if clean == injectScriptPath {
		return m.serveScript(w, r, ctxState)
	}
	if isWharfPath(clean) {
		return next.ServeHTTP(w, r)
	}
	if !m.shouldInterceptRequest(r, clean) {
		return next.ServeHTTP(w, r)
	}

	var ssoMarker string
	if m.AuthOnly {
		authed, marker := m.checkGateAuth(w, r, ctxState)
		if !authed {
			nw := &noSharedCacheHTMLWriter{w: w}
			return next.ServeHTTP(nw, r)
		}
		ssoMarker = marker
	} else if ctxState != nil {
		ssoMarker = ctxState.marker
	} else if c, err := r.Cookie("wharf_sso"); err == nil {
		ssoMarker = c.Value
	}

	ssoState := ssoStateFromMarker(ssoMarker)
	etagSuffix := m.scriptHash + "-" + ssoState

	// 剥离 Range 避免上游返回 206 破坏偏移；过滤 Accept-Encoding 避开不支持解压的算法。
	r.Header.Del("Range")
	r.Header.Del("If-Range")
	if ae := r.Header.Get("Accept-Encoding"); ae != "" {
		if filtered := filterAcceptEncoding(ae); filtered != "" {
			r.Header.Set("Accept-Encoding", filtered)
		} else {
			r.Header.Del("Accept-Encoding")
		}
	}

	rewroteINM, matchedINMTag := rewriteRequestIfNoneMatch(
		r.Header,
		etagSuffix,
		acceptsHTMLHeader(r.Header.Get("Accept")),
	)
	if !rewroteINM {
		r.Header.Del("If-Modified-Since")
	}

	budget := m.budget
	if budget == nil {
		budget = injectBudget
	}
	rw := &injectResponseWriter{
		w:             w,
		header:        make(http.Header),
		maxBuf:        m.MaxBytes,
		budget:        budget,
		authOnly:      m.AuthOnly,
		ssoState:      ssoState,
		scriptHash:    m.scriptHash,
		etagSuffix:    etagSuffix,
		rewroteINM:    rewroteINM,
		matchedINMTag: matchedINMTag,
	}
	defer rw.releaseBudget()
	if err := next.ServeHTTP(rw, r); err != nil {
		return err
	}
	return rw.finish()
}

func (m *Inject) serveScript(w http.ResponseWriter, r *http.Request, ctxState *ssoContext) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil
	}
	if m.AuthOnly {
		authed, _ := m.checkGateAuth(w, r, ctxState)
		forbidSharedCache(w.Header())
		if !authed {
			w.WriteHeader(http.StatusNotFound)
			return nil
		}
	} else {
		matchedVersion := r.URL.Query().Get("v") == m.scriptHash
		switch {
		case m.PrivateCache && matchedVersion:
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		case m.PrivateCache:
			w.Header().Set("Cache-Control", "private, no-cache")
		case matchedVersion:
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		default:
			w.Header().Set("Cache-Control", "public, max-age=60")
		}
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", m.scriptETag)
	if etagListMatches(r.Header.Values("If-None-Match"), m.scriptETag) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(m.scriptBytes)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, err := w.Write(m.scriptBytes)
		return err
	}
	return nil
}

func (m *Inject) shouldInterceptRequest(r *http.Request, clean string) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if r.Header.Get("Upgrade") != "" {
		return false
	}
	if r.Header.Get("Range") != "" && !acceptsHTMLHeader(r.Header.Get("Accept")) {
		return false
	}
	if !matchesInjectPaths(clean, m.cleanPaths) {
		return false
	}
	if dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))); dest != "" {
		switch dest {
		case "document", "iframe", "frame", "fencedframe", "embed", "object":
		default:
			return false
		}
	}
	if accept := strings.TrimSpace(r.Header.Get("Accept")); accept != "" {
		low := strings.ToLower(accept)
		if strings.Contains(low, "text/event-stream") {
			return false
		}
		if !acceptsHTMLOrAny(low) {
			return false
		}
	}
	return true
}

func matchesInjectPaths(clean string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if p == "/" || clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}

var (
	_ caddy.Provisioner           = (*Inject)(nil)
	_ caddy.CleanerUpper          = (*Inject)(nil)
	_ caddyhttp.MiddlewareHandler = (*Inject)(nil)
	_ caddyfile.Unmarshaler       = (*Inject)(nil)
)

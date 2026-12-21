package sso

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const bearerResourcePath = "/.well-known/oauth-protected-resource"

func init() {
	caddy.RegisterModule(Bearer{})
	httpcaddyfile.RegisterHandlerDirective("wharf_bearer", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var b Bearer
		return &b, b.UnmarshalCaddyfile(h.Dispenser)
	})
}

// Bearer 校验 Wharf OIDC 签发的 RS256 access_token，并按 client_id 替换为上游凭据。
type Bearer struct {
	Issuer      string `json:"issuer"`
	Resource    string `json:"resource"`
	JWKSFile    string `json:"jwks_file"`
	KeysFile    string `json:"keys_file"`
	Passthrough bool   `json:"passthrough,omitempty"`

	pubKeys      map[string]*rsa.PublicKey
	clientKeys   map[string]string
	metadataJSON []byte
	wwwAuth      string
	now          func() time.Time
}

type bearerJWKS struct {
	Keys []bearerJWK `json:"keys"`
}

type bearerJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type bearerJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type bearerJWTClaims struct {
	Iss      string          `json:"iss"`
	Sub      string          `json:"sub"`
	Aud      json.RawMessage `json:"aud"`
	ClientID string          `json:"client_id"`
	Azp      string          `json:"azp"`
	Exp      *int64          `json:"exp"`
	Nbf      *int64          `json:"nbf"`
}

type bearerCredKind int

const (
	bearerCredNone bearerCredKind = iota
	bearerCredAuthHeader
	bearerCredXAPIKey
	bearerCredXGoogAPIKey
	bearerCredQueryKey
)

func (Bearer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.wharf_bearer",
		New: func() caddy.Module { return new(Bearer) },
	}
}

func (b *Bearer) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "issuer":
				if !d.Args(&b.Issuer) {
					return d.ArgErr()
				}
			case "resource":
				if !d.Args(&b.Resource) {
					return d.ArgErr()
				}
			case "jwks_file":
				if !d.Args(&b.JWKSFile) {
					return d.ArgErr()
				}
			case "keys_file":
				if !d.Args(&b.KeysFile) {
					return d.ArgErr()
				}
			case "passthrough":
				if d.NextArg() {
					switch d.Val() {
					case "on", "true":
						b.Passthrough = true
					case "off", "false":
						b.Passthrough = false
					default:
						return d.Errf("wharf_bearer: passthrough 参数不对 %q", d.Val())
					}
					if d.NextArg() {
						return d.ArgErr()
					}
				} else {
					b.Passthrough = true
				}
			default:
				return d.Errf("wharf_bearer: 未知选项 %q", d.Val())
			}
		}
	}
	if strings.TrimSpace(b.Issuer) == "" || strings.TrimSpace(b.Resource) == "" {
		return d.Err("wharf_bearer: 缺少 issuer 或 resource")
	}
	if strings.TrimSpace(b.JWKSFile) == "" || strings.TrimSpace(b.KeysFile) == "" {
		return d.Err("wharf_bearer: 缺少 jwks_file 或 keys_file")
	}
	return nil
}

func (b *Bearer) Provision(_ caddy.Context) error {
	b.Issuer = strings.TrimRight(strings.TrimSpace(b.Issuer), "/")
	b.Resource = strings.TrimRight(strings.TrimSpace(b.Resource), "/")
	if b.Issuer == "" || b.Resource == "" {
		return errors.New("wharf_bearer: issuer 与 resource 不能为空")
	}
	if b.now == nil {
		b.now = time.Now
	}

	jwksBytes, err := os.ReadFile(b.JWKSFile)
	if err != nil {
		return fmt.Errorf("wharf_bearer: 读取 jwks_file 失败：%w", err)
	}
	var jwks bearerJWKS
	if err := json.Unmarshal(jwksBytes, &jwks); err != nil {
		return fmt.Errorf("wharf_bearer: 解析 jwks_file 失败：%w", err)
	}
	pubKeys := make(map[string]*rsa.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		pub, err := parseBearerRSA(k.N, k.E)
		if err != nil {
			continue
		}
		pubKeys[k.Kid] = pub
	}
	if len(pubKeys) == 0 {
		return errors.New("wharf_bearer: jwks_file 中没有可用的 RS256 公钥")
	}
	b.pubKeys = pubKeys

	keysBytes, err := os.ReadFile(b.KeysFile)
	if err != nil {
		return fmt.Errorf("wharf_bearer: 读取 keys_file 失败：%w", err)
	}
	rawKeys := map[string]string{}
	if err := json.Unmarshal(keysBytes, &rawKeys); err != nil {
		return fmt.Errorf("wharf_bearer: 解析 keys_file 失败：%w", err)
	}
	clientKeys := make(map[string]string, len(rawKeys))
	for cid, secret := range rawKeys {
		id := strings.ToLower(strings.TrimSpace(cid))
		val := strings.TrimSpace(secret)
		if id != "" && val != "" {
			clientKeys[id] = val
		}
	}
	b.clientKeys = clientKeys

	meta, err := json.Marshal(map[string]any{
		"resource":                 b.Resource,
		"authorization_servers":    []string{b.Issuer},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"openid", "offline_access"},
	})
	if err != nil {
		return err
	}
	b.metadataJSON = meta
	b.wwwAuth = fmt.Sprintf(`Bearer resource_metadata="%s%s"`, b.Resource, bearerResourcePath)
	return nil
}

func (b *Bearer) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.URL.Path == bearerResourcePath {
		return b.serveMetadata(w, r)
	}

	kind, token := extractBearerCred(r)
	if kind == bearerCredNone {
		b.unauthorized(w, "missing_credentials", "缺少访问凭据")
		return nil
	}

	if looksLikeBearerJWT(token) {
		clientID, err := b.verifyJWT(token)
		if err != nil {
			b.unauthorized(w, "invalid_token", "OIDC 令牌无效或已过期")
			return nil
		}
		upstreamKey, ok := b.clientKeys[clientID]
		if !ok {
			writeBearerJSONError(w, http.StatusForbidden, "client_not_allowed", "该 OIDC 客户端未授权访问此路由")
			return nil
		}
		replaceBearerCred(r, kind, upstreamKey)
		return next.ServeHTTP(w, r)
	}

	if !b.Passthrough {
		b.unauthorized(w, "invalid_token", "此路由仅接受 OIDC Bearer 令牌")
		return nil
	}
	return next.ServeHTTP(w, r)
}

func (b *Bearer) serveMetadata(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return nil
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(b.metadataJSON)
	}
	return nil
}

func (b *Bearer) verifyJWT(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("invalid jwt segments")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	var hdr bearerJWTHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", err
	}
	if hdr.Alg != "RS256" {
		return "", errors.New("unsupported alg")
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "at+jwt") && !strings.EqualFold(hdr.Typ, "jwt") {
		return "", errors.New("unsupported typ")
	}

	pub := pickBearerKey(b.pubKeys, hdr.Kid)
	if pub == nil {
		return "", errors.New("unknown kid")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		return "", err
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims bearerJWTClaims
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return "", err
	}
	if strings.TrimRight(claims.Iss, "/") != b.Issuer {
		return "", errors.New("issuer mismatch")
	}
	now := b.now().Unix()
	if claims.Exp == nil || now > *claims.Exp+CLOCK_SKEW {
		return "", errors.New("token expired")
	}
	if claims.Nbf != nil && now+CLOCK_SKEW < *claims.Nbf {
		return "", errors.New("token not active")
	}
	auds, err := parseBearerAud(claims.Aud)
	if err != nil {
		return "", err
	}
	cid := strings.TrimSpace(claims.ClientID)
	if cid == "" {
		cid = strings.TrimSpace(claims.Azp)
	}
	if cid == "" && len(auds) == 1 {
		cid = strings.TrimSpace(auds[0])
	}
	if cid == "" {
		return "", errors.New("missing client_id")
	}
	if len(auds) > 0 && !bearerContainsFold(auds, cid) {
		return "", errors.New("aud mismatch")
	}
	return strings.ToLower(cid), nil
}

func pickBearerKey(keys map[string]*rsa.PublicKey, kid string) *rsa.PublicKey {
	if kid != "" {
		return keys[kid]
	}
	if len(keys) == 1 {
		for _, k := range keys {
			return k
		}
	}
	return nil
}

func parseBearerAud(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if strings.TrimSpace(single) == "" {
			return nil, nil
		}
		return []string{single}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func bearerContainsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

func parseBearerRSA(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid n")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("invalid e")
	}
	var e int
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}
	if e < 3 {
		return nil, errors.New("invalid e")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

func extractBearerCred(r *http.Request) (bearerCredKind, string) {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			if tok := strings.TrimSpace(auth[7:]); tok != "" {
				return bearerCredAuthHeader, tok
			}
		}
	}
	if key := strings.TrimSpace(r.Header.Get("x-api-key")); key != "" {
		return bearerCredXAPIKey, key
	}
	if key := strings.TrimSpace(r.Header.Get("x-goog-api-key")); key != "" {
		return bearerCredXGoogAPIKey, key
	}
	if key := strings.TrimSpace(r.URL.Query().Get("key")); key != "" {
		return bearerCredQueryKey, key
	}
	return bearerCredNone, ""
}

func looksLikeBearerJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) < 4 {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func replaceBearerCred(r *http.Request, kind bearerCredKind, key string) {
	r.Header.Del("Authorization")
	r.Header.Del("x-api-key")
	r.Header.Del("x-goog-api-key")

	q := r.URL.Query()
	hadQueryKey := q.Has("key")
	if hadQueryKey {
		q.Del("key")
	}

	switch kind {
	case bearerCredXAPIKey:
		r.Header.Set("x-api-key", key)
	case bearerCredXGoogAPIKey:
		r.Header.Set("x-goog-api-key", key)
	case bearerCredQueryKey:
		q.Set("key", key)
	default:
		r.Header.Set("Authorization", "Bearer "+key)
	}

	if hadQueryKey || kind == bearerCredQueryKey {
		r.URL.RawQuery = q.Encode()
	}
}

func (b *Bearer) unauthorized(w http.ResponseWriter, code, msg string) {
	w.Header().Set("WWW-Authenticate", b.wwwAuth)
	writeBearerJSONError(w, http.StatusUnauthorized, code, msg)
}

func writeBearerJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"type":    code,
			"message": msg,
		},
	})
}

var (
	_ caddy.Provisioner           = (*Bearer)(nil)
	_ caddyhttp.MiddlewareHandler = (*Bearer)(nil)
	_ caddyfile.Unmarshaler       = (*Bearer)(nil)
)

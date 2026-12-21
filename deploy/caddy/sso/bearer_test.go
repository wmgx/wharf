package sso

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func signBearerTestJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hRaw, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "at+jwt", "kid": kid})
	pRaw, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hRaw)
	p := base64.RawURLEncoding.EncodeToString(pRaw)
	digest := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestBearerHandlerMainAndErrorPaths(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	badPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate bad rsa key: %v", err)
	}

	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "jwks.json")
	keysPath := filepath.Join(dir, "ai.example.test.json")

	eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
	jwksData, _ := json.Marshal(map[string]any{
		"keys": []any{map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(eBytes),
		}},
	})
	if err := os.WriteFile(jwksPath, jwksData, 0o600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}
	if err := os.WriteFile(keysPath, []byte(`{"notes-app":"sk-upstream-notes"}`), 0o600); err != nil {
		t.Fatalf("write keys: %v", err)
	}

	d := caddyfile.NewTestDispenser(`wharf_bearer {
		issuer https://wharf.example.test
		resource https://ai.example.test
		jwks_file ` + jwksPath + `
		keys_file ` + keysPath + `
		passthrough on
	}`)
	var h Bearer
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth":  r.Header.Get("Authorization"),
			"x_api": r.Header.Get("x-api-key"),
			"q_key": r.URL.Query().Get("key"),
		})
		return nil
	})

	// 1. RFC 9728 发现端点
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, bearerResourcePath, nil)
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("metadata err: %v", err)
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https://wharf.example.test") {
		t.Fatalf("unexpected metadata: %d %s", rec.Code, rec.Body.String())
	}

	// 2. 有效 JWT（Bearer / x-api-key / ?key=）原位替换为上游 Key
	now := time.Now().Unix()
	jwt := signBearerTestJWT(t, priv, "k1", map[string]any{
		"iss": "https://wharf.example.test", "sub": "u1", "aud": "notes-app", "client_id": "notes-app", "exp": now + 300,
	})

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auth":"Bearer sk-upstream-notes"`) {
		t.Fatalf("bearer exchange failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	req.Header.Set("x-api-key", jwt)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"x_api":"sk-upstream-notes"`) {
		t.Fatalf("x-api-key exchange failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1beta/models?key="+jwt, nil)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"q_key":"sk-upstream-notes"`) {
		t.Fatalf("query key exchange failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. 非 JWT 传统 Key 透传
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer sk-legacy")
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auth":"Bearer sk-legacy"`) {
		t.Fatalf("passthrough failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. 失败路径：无凭据 401 + WWW-Authenticate、错签名 401、未授权客户端 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), bearerResourcePath) {
		t.Fatalf("expected 401 with discovery header, got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	badSig := signBearerTestJWT(t, badPriv, "k1", map[string]any{
		"iss": "https://wharf.example.test", "sub": "u1", "aud": "notes-app", "client_id": "notes-app", "exp": now + 300,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+badSig)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad sig, got %d", rec.Code)
	}

	unlisted := signBearerTestJWT(t, priv, "k1", map[string]any{
		"iss": "https://wharf.example.test", "sub": "u1", "aud": "other-app", "client_id": "other-app", "exp": now + 300,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+unlisted)
	_ = h.ServeHTTP(rec, req, next)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted client, got %d", rec.Code)
	}
}

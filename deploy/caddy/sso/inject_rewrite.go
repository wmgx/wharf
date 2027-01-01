package sso

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

func acceptsHTMLOrAny(lowAccept string) bool {
	for _, part := range strings.Split(lowAccept, ",") {
		media, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		media = strings.TrimSpace(media)
		if media != "text/html" && media != "text/*" && media != "*/*" {
			continue
		}
		if isZeroQuality(params) {
			continue
		}
		return true
	}
	return false
}

func acceptsHTMLHeader(accept string) bool {
	low := strings.ToLower(accept)
	for _, part := range strings.Split(low, ",") {
		media, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.TrimSpace(media) == "text/html" && !isZeroQuality(params) {
			return true
		}
	}
	return false
}

func isZeroQuality(params string) bool {
	for _, kv := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
			if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q <= 0 {
				return true
			}
		}
	}
	return false
}

func ssoStateFromMarker(marker string) string {
	switch marker {
	case "1", "ok":
		return "ok"
	case "fail":
		return "fail"
	default:
		return "none"
	}
}

func filterAcceptEncoding(raw string) string {
	var keep []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		enc, params, _ := strings.Cut(trimmed, ";")
		enc = strings.ToLower(strings.TrimSpace(enc))
		if isZeroQuality(params) {
			continue
		}
		switch enc {
		case "gzip", "x-gzip", "deflate", "identity":
			keep = append(keep, trimmed)
		}
	}
	return strings.Join(keep, ", ")
}

func addVary(h http.Header, token string) {
	for _, raw := range strings.Split(token, ",") {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		existing := h.Values("Vary")
		found := false
		for _, line := range existing {
			for _, part := range strings.Split(line, ",") {
				p := strings.TrimSpace(part)
				if p == "*" || strings.EqualFold(p, t) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			h.Add("Vary", t)
		}
	}
}

func forbidSharedCache(h http.Header) {
	h.Set("Cache-Control", "private, no-store")
	h.Del("Expires")
	addVary(h, "Cookie")
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Set-Cookie") {
			for _, v := range vals {
				dst.Add(k, v)
			}
			continue
		}
		if strings.EqualFold(k, "Vary") {
			for _, v := range vals {
				addVary(dst, v)
			}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[k] = cp
	}
}

func parseETag(raw string) (weak bool, inner string, ok bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "W/") {
		weak = true
		s = s[2:]
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return weak, s[1 : len(s)-1], true
	}
	if s == "" {
		return false, "", false
	}
	return weak, s, true
}

func rewriteETag(raw, suffix string) string {
	weak, inner, ok := parseETag(raw)
	if !ok {
		return raw
	}
	marker := injectETagMarkerS
	if weak {
		marker = injectETagMarkerW
	}
	return `W/"` + inner + marker + suffix + `"`
}

func splitETags(raw string) []string {
	var out []string
	inQuote := false
	escaped := false
	start := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
		} else if c == ',' {
			if tok := strings.TrimSpace(raw[start:i]); tok != "" {
				out = append(out, tok)
			}
			start = i + 1
		}
	}
	if tok := strings.TrimSpace(raw[start:]); tok != "" {
		out = append(out, tok)
	}
	return out
}

func etagListMatches(values []string, target string) bool {
	_, targetInner, ok := parseETag(target)
	if !ok {
		return false
	}
	for _, line := range values {
		for _, tok := range splitETags(line) {
			if tok == "*" {
				return true
			}
			if _, inner, ok := parseETag(tok); ok && inner == targetInner {
				return true
			}
		}
	}
	return false
}

func unwrapInjectETag(tok string) (orig string, suffix string, isWharf bool) {
	_, inner, ok := parseETag(tok)
	if !ok {
		return "", "", false
	}
	if idx := strings.LastIndex(inner, injectETagMarkerS); idx >= 0 {
		return `"` + inner[:idx] + `"`, inner[idx+len(injectETagMarkerS):], true
	}
	if idx := strings.LastIndex(inner, injectETagMarkerW); idx >= 0 {
		return `W/"` + inner[:idx] + `"`, inner[idx+len(injectETagMarkerW):], true
	}
	return "", "", false
}

func rewriteRequestIfNoneMatch(h http.Header, currentSuffix string, explicitHTML bool) (rewrote bool, matchedTag string) {
	values := h.Values("If-None-Match")
	if len(values) == 0 {
		return false, ""
	}
	var kept []string
	hadStale := false
	for _, line := range values {
		for _, tok := range splitETags(line) {
			if tok == "*" {
				kept = append(kept, tok)
				continue
			}
			if orig, suf, isWharf := unwrapInjectETag(tok); isWharf {
				if suf == currentSuffix {
					kept = append(kept, orig)
					rewrote = true
					if matchedTag == "" {
						matchedTag = tok
					}
				} else {
					hadStale = true
				}
				continue
			}
			if explicitHTML {
				hadStale = true
				continue
			}
			kept = append(kept, tok)
		}
	}
	if !rewrote && !hadStale {
		return false, ""
	}
	h.Del("If-None-Match")
	if len(kept) > 0 {
		h.Set("If-None-Match", strings.Join(kept, ", "))
	}
	return rewrote, matchedTag
}

type noSharedCacheHTMLWriter struct {
	w           http.ResponseWriter
	wroteHeader bool
}

func (nw *noSharedCacheHTMLWriter) Header() http.Header { return nw.w.Header() }

func (nw *noSharedCacheHTMLWriter) WriteHeader(code int) {
	if !nw.wroteHeader && (code == http.StatusNotModified || (code == http.StatusOK && isHTMLContentType(nw.w.Header().Get("Content-Type")))) {
		forbidSharedCache(nw.w.Header())
	}
	if code >= 200 || code == http.StatusSwitchingProtocols {
		nw.wroteHeader = true
	}
	nw.w.WriteHeader(code)
}

func (nw *noSharedCacheHTMLWriter) Write(p []byte) (int, error) {
	if !nw.wroteHeader {
		if nw.w.Header().Get("Content-Type") == "" && isHTMLContentType(http.DetectContentType(p)) {
			forbidSharedCache(nw.w.Header())
		}
		nw.WriteHeader(http.StatusOK)
	}
	return nw.w.Write(p)
}

func (nw *noSharedCacheHTMLWriter) Flush() {
	if f, ok := nw.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (nw *noSharedCacheHTMLWriter) Unwrap() http.ResponseWriter { return nw.w }

type injectResponseWriter struct {
	w               http.ResponseWriter
	header          http.Header
	wroteHeader     bool
	decided         bool
	buffering       bool
	passthrough     bool
	statusCode      int
	contentEncoding string
	maxBuf          int
	buf             bytes.Buffer
	budget          *byteBudget
	reserved        int
	authOnly        bool
	ssoState        string
	scriptHash      string
	etagSuffix      string
	rewroteINM      bool
	matchedINMTag   string
}

func (rw *injectResponseWriter) releaseBudget() {
	if rw.reserved > 0 {
		rw.budget.release(rw.reserved)
		rw.reserved = 0
	}
}

func (rw *injectResponseWriter) Header() http.Header {
	if rw.passthrough {
		return rw.w.Header()
	}
	return rw.header
}

func (rw *injectResponseWriter) Unwrap() http.ResponseWriter { return rw.w }

func (rw *injectResponseWriter) Flush() {
	if rw.passthrough {
		if f, ok := rw.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func isHTMLContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	media, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(media, "text/html")
}

func isAttachment(cd string) bool {
	if strings.TrimSpace(cd) == "" {
		return false
	}
	disp, _, err := mime.ParseMediaType(cd)
	if err == nil {
		return strings.EqualFold(disp, "attachment")
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cd)), "attachment")
}

func parseSupportedEncoding(vals []string) (string, bool) {
	var enc string
	for _, line := range vals {
		for _, part := range strings.Split(line, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" || tok == "identity" {
				continue
			}
			if enc != "" {
				return "", false
			}
			switch tok {
			case "gzip", "x-gzip":
				enc = "gzip"
			case "deflate":
				enc = "deflate"
			default:
				return "", false
			}
		}
	}
	return enc, true
}

func (rw *injectResponseWriter) startPassthrough(code int) {
	rw.decided = true
	rw.buffering = false
	rw.passthrough = true
	rw.statusCode = code
	copyHeaders(rw.w.Header(), rw.header)
	rw.wroteHeader = true
	rw.w.WriteHeader(code)
}

func (rw *injectResponseWriter) WriteHeader(code int) {
	if rw.decided {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		copyHeaders(rw.w.Header(), rw.header)
		rw.w.WriteHeader(code)
		return
	}
	if code == http.StatusNotModified {
		if rw.rewroteINM {
			if etag := rw.header.Get("ETag"); etag != "" {
				rw.header.Set("ETag", rewriteETag(etag, rw.etagSuffix))
			} else if rw.matchedINMTag != "" {
				rw.header.Set("ETag", rw.matchedINMTag)
			}
			addVary(rw.header, "Cookie")
		}
		if rw.authOnly {
			forbidSharedCache(rw.header)
		}
		rw.startPassthrough(code)
		return
	}
	if code != http.StatusOK {
		rw.startPassthrough(code)
		return
	}
	if !isHTMLContentType(rw.header.Get("Content-Type")) {
		rw.startPassthrough(code)
		return
	}
	if isAttachment(rw.header.Get("Content-Disposition")) {
		rw.startPassthrough(code)
		return
	}
	if strings.EqualFold(strings.TrimSpace(rw.header.Get("X-Accel-Buffering")), "no") {
		rw.startPassthrough(code)
		return
	}
	enc, ok := parseSupportedEncoding(rw.header.Values("Content-Encoding"))
	if !ok {
		rw.startPassthrough(code)
		return
	}
	if cl := strings.TrimSpace(rw.header.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > int64(rw.maxBuf) {
			if rw.authOnly {
				forbidSharedCache(rw.header)
			}
			rw.startPassthrough(code)
			return
		}
	}
	rw.decided = true
	rw.buffering = true
	rw.statusCode = code
	rw.contentEncoding = enc
}

func (rw *injectResponseWriter) Write(p []byte) (int, error) {
	if !rw.decided {
		if rw.header.Get("Content-Type") == "" {
			rw.header.Set("Content-Type", http.DetectContentType(p))
		}
		rw.WriteHeader(http.StatusOK)
	}
	if rw.passthrough {
		return rw.w.Write(p)
	}
	if rw.buf.Len()+len(p) > rw.maxBuf || !rw.budget.reserve(len(p)) {
		return rw.flushOverflow(p)
	}
	rw.reserved += len(p)
	return rw.buf.Write(p)
}

func (rw *injectResponseWriter) flushOverflow(p []byte) (int, error) {
	rw.buffering = false
	rw.passthrough = true
	if rw.authOnly {
		forbidSharedCache(rw.header)
	}
	copyHeaders(rw.w.Header(), rw.header)
	rw.wroteHeader = true
	rw.w.WriteHeader(rw.statusCode)
	if rw.buf.Len() > 0 {
		buffered := rw.buf.Bytes()
		rw.buf = bytes.Buffer{}
		if _, err := rw.w.Write(buffered); err != nil {
			return 0, err
		}
	}
	rw.releaseBudget()
	return rw.w.Write(p)
}

func (rw *injectResponseWriter) writeUntouched(raw []byte) error {
	if rw.authOnly {
		forbidSharedCache(rw.header)
	}
	copyHeaders(rw.w.Header(), rw.header)
	rw.wroteHeader = true
	rw.w.WriteHeader(rw.statusCode)
	if len(raw) == 0 {
		return nil
	}
	_, err := rw.w.Write(raw)
	return err
}

func (rw *injectResponseWriter) finish() error {
	defer rw.releaseBudget()
	if !rw.decided || rw.passthrough || !rw.buffering {
		return nil
	}
	raw := rw.buf.Bytes()
	if rw.contentEncoding != "" {
		return rw.finishEncoded(raw)
	}
	idx := lastIndexFold(raw, []byte("</body>"))
	if idx < 0 {
		return rw.writeUntouched(raw)
	}
	tag := rw.scriptTag()
	rw.startModified(len(raw) + len(tag))
	return writeParts(rw.w, raw[:idx], tag, raw[idx:])
}

func (rw *injectResponseWriter) scriptTag() []byte {
	return []byte(fmt.Sprintf(`<script src="%s?v=%s" defer data-wharf-sso="%s"></script>`, injectScriptPath, rw.scriptHash, rw.ssoState))
}

// startModified 写出注入后响应的状态和头。
func (rw *injectResponseWriter) startModified(length int) {
	rw.header.Set("Content-Length", strconv.Itoa(length))
	rw.header.Del("Content-MD5")
	if etag := rw.header.Get("ETag"); etag != "" {
		rw.header.Set("ETag", rewriteETag(etag, rw.etagSuffix))
	}
	addVary(rw.header, "Cookie")
	if rw.authOnly {
		forbidSharedCache(rw.header)
	}
	copyHeaders(rw.w.Header(), rw.header)
	rw.wroteHeader = true
	rw.w.WriteHeader(rw.statusCode)
}

func (rw *injectResponseWriter) finishEncoded(raw []byte) error {
	out, ok := rw.injectEncoded(raw)
	if !ok {
		return rw.writeUntouched(raw)
	}
	rw.buf = bytes.Buffer{}
	rw.startModified(len(out))
	_, err := rw.w.Write(out)
	return err
}

// injectEncoded 只做内存计算，返回前释放名额，不会被慢客户端占住。
func (rw *injectResponseWriter) injectEncoded(raw []byte) ([]byte, bool) {
	injectCodecSem <- struct{}{}
	defer func() { <-injectCodecSem }()
	htmlBytes, rawDeflate, err := decompressLimited(raw, rw.contentEncoding, rw.maxBuf)
	if err != nil {
		return nil, false
	}
	idx := lastIndexFold(htmlBytes, []byte("</body>"))
	if idx < 0 {
		return nil, false
	}
	out, err := compressParts(rw.contentEncoding, rawDeflate, htmlBytes[:idx], rw.scriptTag(), htmlBytes[idx:])
	return out, err == nil
}

func decompressLimited(raw []byte, enc string, limit int) ([]byte, bool, error) {
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, err
		}
		defer gr.Close()
		out, err := readLimited(gr, limit)
		return out, false, err
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err == nil {
			defer zr.Close()
			out, err := readLimited(zr, limit)
			return out, false, err
		}
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		out, err := readLimited(fr, limit)
		return out, true, err
	default:
		return nil, false, errors.New("unsupported encoding")
	}
}

func readLimited(r io.Reader, limit int) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(out) > limit {
		return nil, errors.New("decompressed body exceeds limit")
	}
	return out, nil
}

func writeParts(w io.Writer, parts ...[]byte) error {
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

func compressParts(enc string, rawDeflate bool, parts ...[]byte) ([]byte, error) {
	var buf bytes.Buffer
	switch enc {
	case "gzip":
		gw := gzip.NewWriter(&buf)
		if err := writeParts(gw, parts...); err != nil {
			return nil, err
		}
		if err := gw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "deflate":
		if rawDeflate {
			fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
			if err != nil {
				return nil, err
			}
			if err := writeParts(fw, parts...); err != nil {
				return nil, err
			}
			if err := fw.Close(); err != nil {
				return nil, err
			}
			return buf.Bytes(), nil
		}
		zw := zlib.NewWriter(&buf)
		if err := writeParts(zw, parts...); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		return nil, errors.New("unsupported encoding")
	}
}

// lastIndexFold 在 haystack 中从后往前不区分 ASCII 大小写查找 needle。
func lastIndexFold(haystack, needle []byte) int {
	n := len(needle)
	if n == 0 || len(haystack) < n {
		return -1
	}
	for i := len(haystack) - n; i >= 0; i-- {
		match := true
		for j := 0; j < n; j++ {
			a := haystack[i+j]
			b := needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

var (
	_ http.Flusher = (*injectResponseWriter)(nil)
	_ http.Flusher = (*noSharedCacheHTMLWriter)(nil)
)

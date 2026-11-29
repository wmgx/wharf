package sso

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(InFlight{})
	httpcaddyfile.RegisterHandlerDirective("wharf_inflight", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var m InFlight
		return &m, m.UnmarshalCaddyfile(h.Dispenser)
	})
}

// InFlight limits concurrent in-flight requests to an upstream route.
type InFlight struct {
	Max  int            `json:"max"`
	Wait caddy.Duration `json:"wait,omitempty"`
	sem  chan struct{}
}

func (InFlight) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.wharf_inflight",
		New: func() caddy.Module { return new(InFlight) },
	}
}

func (m *InFlight) Provision(_ caddy.Context) error {
	if m.Max <= 0 {
		return fmt.Errorf("wharf_inflight: max must be > 0")
	}
	if m.Wait < 0 {
		return fmt.Errorf("wharf_inflight: wait must be >= 0")
	}
	m.sem = make(chan struct{}, m.Max)
	return nil
}

func (m *InFlight) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			n, err := strconv.Atoi(d.Val())
			if err != nil || n <= 0 {
				return d.Errf("wharf_inflight: invalid max %q", d.Val())
			}
			m.Max = n
			if d.NextArg() {
				dur, err := caddy.ParseDuration(d.Val())
				if err != nil || dur < 0 {
					return d.Errf("wharf_inflight: invalid wait %q", d.Val())
				}
				m.Wait = caddy.Duration(dur)
			}
			if d.NextArg() {
				return d.ArgErr()
			}
		}
		for d.NextBlock(0) {
			switch d.Val() {
			case "max":
				if !d.NextArg() {
					return d.ArgErr()
				}
				n, err := strconv.Atoi(d.Val())
				if err != nil || n <= 0 {
					return d.Errf("wharf_inflight: invalid max %q", d.Val())
				}
				m.Max = n
			case "wait":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := caddy.ParseDuration(d.Val())
				if err != nil || dur < 0 {
					return d.Errf("wharf_inflight: invalid wait %q", d.Val())
				}
				m.Wait = caddy.Duration(dur)
			default:
				return d.Errf("wharf_inflight: unknown subdirective %q", d.Val())
			}
			if d.NextArg() {
				return d.ArgErr()
			}
		}
	}
	if m.Max <= 0 {
		return d.Err("wharf_inflight: max is required")
	}
	return nil
}

func (m *InFlight) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if m.sem == nil {
		return next.ServeHTTP(w, r)
	}
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
		return next.ServeHTTP(w, r)
	default:
	}
	if m.Wait > 0 {
		timer := time.NewTimer(time.Duration(m.Wait))
		select {
		case m.sem <- struct{}{}:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			defer func() { <-m.sem }()
			return next.ServeHTTP(w, r)
		case <-r.Context().Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil
		case <-timer.C:
		}
	}
	w.Header().Set("Retry-After", "2")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("service busy, try again later\n"))
	return nil
}

var (
	_ caddy.Provisioner           = (*InFlight)(nil)
	_ caddyhttp.MiddlewareHandler = (*InFlight)(nil)
	_ caddyfile.Unmarshaler       = (*InFlight)(nil)
)

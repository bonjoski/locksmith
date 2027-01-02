package rotator

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

const (
	// MaxResponseBytes is the default cap on rotator HTTP responses (1 MiB).
	MaxResponseBytes int64 = 1 << 20
	// MaxListResponseBytes caps rotator list/discovery HTTP responses (4 MiB).
	MaxListResponseBytes int64 = 4 << 20
)

var (
	// ErrInvalidResponseLimit indicates a non-positive or overflowing response limit.
	ErrInvalidResponseLimit = errors.New("invalid rotator response byte limit")
	// ErrResponseTooLarge indicates an upstream rotator HTTP response exceeded the byte cap.
	ErrResponseTooLarge = errors.New("rotator response exceeded byte limit")
	// ErrInsecureEndpoint indicates a non-HTTPS non-loopback endpoint was rejected.
	ErrInsecureEndpoint = errors.New("plain HTTP not allowed for rotator API - use HTTPS")
	// ErrRedirectBlocked indicates a cross-origin, downgrade, or excessive redirect was rejected.
	ErrRedirectBlocked = errors.New("rotator redirect rejected")
)

// WipeBytes zeroes b in place without being elided by dead-store elimination.
//
//go:noinline
func WipeBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func wipeBytes(b []byte) {
	WipeBytes(b)
}

// ReadBoundedBody reads at most limit bytes from r, wiping partial buffers on error or overflow.
func ReadBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidResponseLimit, limit)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		if len(data) > 0 {
			wipeBytes(data)
		}
		return nil, err
	}
	if int64(len(data)) > limit {
		wipeBytes(data)
		return nil, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, limit)
	}
	return data, nil
}

// ValidateHTTPSOrLoopback requires HTTPS, allowing plain HTTP strictly for exact loopback hosts.
func ValidateHTTPSOrLoopback(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid rotator endpoint URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if u.User == nil && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
			return nil
		}
		return ErrInsecureEndpoint
	}
	if scheme == "" {
		// Callers resolve scheme-less URLs to https.
		return nil
	}
	return fmt.Errorf("unsupported rotator URL scheme %q", u.Scheme)
}

// NewHTTPClient builds an HTTP client with timeout and strict same-origin redirect blocking.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 {
				return nil
			}
			if len(via) >= 3 {
				return fmt.Errorf("%w: too many redirects", ErrRedirectBlocked)
			}
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
				return fmt.Errorf("%w: cross-origin or scheme change from %s://%s to %s://%s denied",
					ErrRedirectBlocked, orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}
}

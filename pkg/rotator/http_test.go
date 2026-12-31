package rotator

import (
	"bytes"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewHTTPClientBlocksCrossOriginDowngradeAndLoop(t *testing.T) {
	t.Run("allows_same_origin_within_hop_limit", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		client := NewHTTPClient(5 * time.Second)
		resp, err := client.Get(srv.URL + "/start")
		if err != nil {
			t.Fatalf("expected same-origin redirect to succeed, got: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected status 200, got %d", resp.StatusCode)
		}
	})

	t.Run("blocks_cross_origin_redirect", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
		}))
		defer origin.Close()

		client := NewHTTPClient(5 * time.Second)
		resp, err := client.Get(origin.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked for cross-origin redirect, got: %v", err)
		}
	})

	t.Run("blocks_https_to_http_downgrade", func(t *testing.T) {
		plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer plainTarget.Close()

		tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainTarget.URL+"/downgrade", http.StatusFound)
		}))
		defer tlsOrigin.Close()

		client := NewHTTPClient(5 * time.Second)
		client.Transport = tlsOrigin.Client().Transport

		resp, err := client.Get(tlsOrigin.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked for https->http downgrade, got: %v", err)
		}

		// Also verify CheckRedirect rejects same-host scheme downgrade directly.
		origReq, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
		nextReq, _ := http.NewRequest(http.MethodGet, "http://api.example.com/v1", nil)
		if err := client.CheckRedirect(nextReq, []*http.Request{origReq}); !errors.Is(err, ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked for same-host scheme downgrade, got: %v", err)
		}
	})

	t.Run("blocks_redirect_loop_at_3_hops", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/loop", http.StatusFound)
		}))
		defer srv.Close()

		client := NewHTTPClient(5 * time.Second)
		resp, err := client.Get(srv.URL + "/loop")
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrRedirectBlocked) {
			t.Fatalf("expected ErrRedirectBlocked for >=3-hop loop, got: %v", err)
		}
	})
}

func TestValidateHTTPSOrLoopback(t *testing.T) {
	userinfoHost := "http://" + "alice" + "@" + "127.0.0.1:8080/api"

	cases := []struct {
		name    string
		url     string
		wantErr error
		anyErr  bool
	}{
		{name: "https", url: "https://api.example.com/v1"},
		{name: "https_uppercase", url: "HTTPS://api.example.com/v1"},
		{name: "empty_scheme", url: "api.example.com/v1"},
		{name: "loopback_localhost", url: "http://localhost:8080/v1"},
		{name: "loopback_ipv4", url: "http://127.0.0.1:8080/v1"},
		{name: "loopback_ipv6", url: "http://[::1]:8080/v1"},
		{name: "uppercase_http_loopback", url: "HTTP://localhost:8080/v1"},
		{name: "uppercase_http_remote", url: "HTTP://api.example.com/v1", wantErr: ErrInsecureEndpoint},
		{name: "non_exact_loopback_127_0_0_2", url: "http://127.0.0.2:8080/v1", wantErr: ErrInsecureEndpoint},
		{name: "userinfo_loopback", url: userinfoHost, wantErr: ErrInsecureEndpoint},
		{name: "file_scheme", url: "file:///etc/passwd", anyErr: true},
		{name: "invalid_url", url: "://bad-url", anyErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHTTPSOrLoopback(tc.url)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateHTTPSOrLoopback(%q) = %v, want %v", tc.url, err, tc.wantErr)
				}
				return
			}
			if tc.anyErr {
				if err == nil {
					t.Fatalf("ValidateHTTPSOrLoopback(%q) = nil, want error", tc.url)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateHTTPSOrLoopback(%q) = %v, want nil", tc.url, err)
			}
		})
	}
}

type failingReader struct {
	payload []byte
	err     error
	read    bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.read {
		f.read = true
		n := copy(p, f.payload)
		return n, f.err
	}
	return 0, f.err
}

func TestReadBoundedBody(t *testing.T) {
	t.Run("invalid_limits", func(t *testing.T) {
		for _, limit := range []int64{0, -1, math.MaxInt64} {
			data, err := ReadBoundedBody(strings.NewReader("abc"), limit)
			if data != nil || !errors.Is(err, ErrInvalidResponseLimit) {
				t.Fatalf("limit=%d: got data=%v err=%v, want ErrInvalidResponseLimit", limit, data, err)
			}
		}
	})

	t.Run("within_limit", func(t *testing.T) {
		data, err := ReadBoundedBody(strings.NewReader("hello"), 5)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Equal(data, []byte("hello")) {
			t.Fatalf("got %q, want %q", data, "hello")
		}
	})

	t.Run("overflow_returns_err_and_nil_slice", func(t *testing.T) {
		data, err := ReadBoundedBody(strings.NewReader("123456"), 5)
		if data != nil || !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("got data=%v err=%v, want ErrResponseTooLarge", data, err)
		}
	})

	t.Run("reader_error_returns_err_and_nil_slice", func(t *testing.T) {
		boom := errors.New("stream reset")
		r := &failingReader{payload: []byte("partial-data"), err: boom}
		data, err := ReadBoundedBody(r, 64)
		if data != nil || !errors.Is(err, boom) {
			t.Fatalf("got data=%v err=%v, want %v", data, err, boom)
		}
	})
}

func TestWipeBytesZeroesBuffer(t *testing.T) {
	buf := []byte("sensitive-rotator-payload-0123456789")
	wipeBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("buf[%d] = %d, want 0", i, b)
		}
	}
}

package rotator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonjoski/kit/resilience"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type trackingBody struct {
	io.Reader
	closed *atomic.Bool
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestDoWithResilience_SynctestRetryAndBodyReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var closedFlags []*atomic.Bool

		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := attempts.Add(1)
				if r.Body != nil {
					bodyBytes, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					if string(bodyBytes) != `{"action":"rotate"}` {
						t.Fatalf("attempt %d: got body %q, want %q", n, string(bodyBytes), `{"action":"rotate"}`)
					}
				}

				closed := &atomic.Bool{}
				closedFlags = append(closedFlags, closed)

				if n == 1 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Retry-After": []string{"1"}},
						Body:       &trackingBody{Reader: strings.NewReader("rate limited"), closed: closed},
					}, nil
				}
				if n == 2 {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     make(http.Header),
						Body:       &trackingBody{Reader: strings.NewReader("unavailable"), closed: closed},
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       &trackingBody{Reader: strings.NewReader(`{"ok":true}`), closed: closed},
				}, nil
			}),
		}

		breakers := NewTargetBreakers(resilience.BreakerConfig{
			FailureThreshold: 3,
			ResetTimeout:     5 * time.Second,
		})

		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.example.com/rotate", bytes.NewReader([]byte(`{"action":"rotate"}`)))
		if err != nil {
			t.Fatalf("NewRequestWithContext: %v", err)
		}
		req.Header.Set("Idempotency-Key", "rot-idem-1")

		start := time.Now()
		body, status, err := DoWithResilience(context.Background(), client, req, DoConfig{
			Op:       "test rotate",
			Breakers: breakers,
			Retry: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   100 * time.Millisecond,
				MaxDelay:    2 * time.Second,
				Jitter:      resilience.JitterFull,
				RandFloat64: func() float64 { return 0.5 },
			},
			ExpectedStatuses: []int{http.StatusOK},
		})
		elapsed := time.Since(start)

		if err != nil {
			t.Fatalf("DoWithResilience: %v", err)
		}
		if status != http.StatusOK || string(body) != `{"ok":true}` {
			t.Fatalf("got status=%d body=%q, want 200 %q", status, string(body), `{"ok":true}`)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3", attempts.Load())
		}
		if elapsed < time.Second || elapsed > 2*time.Second {
			t.Fatalf("expected virtualized Retry-After + backoff in [1s, 2s], got %v", elapsed)
		}
		for i, closed := range closedFlags {
			if !closed.Load() {
				t.Fatalf("attempt %d response body was not closed", i+1)
			}
		}
	})
}

func TestDoWithResilience_SynctestMutating503RequiresIdempotencyKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := attempts.Add(1)
				if n == 1 {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("busy")),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				}, nil
			}),
		}

		retryCfg := resilience.RetryConfig{
			MaxAttempts: 3,
			BaseDelay:   50 * time.Millisecond,
			MaxDelay:    time.Second,
			RandFloat64: func() float64 { return 0.5 },
		}

		// Without Idempotency-Key, mutating POST must NOT retry on 503.
		reqNoKey, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://mutating.example.com/v1", bytes.NewReader([]byte(`{}`)))
		_, _, err := DoWithResilience(context.Background(), client, reqNoKey, DoConfig{
			Op:       "mutating post no key",
			Breakers: NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5}),
			Retry:    retryCfg,
		})
		if err == nil || attempts.Load() != 1 {
			t.Fatalf("expected single attempt without Idempotency-Key on 503, got attempts=%d err=%v", attempts.Load(), err)
		}

		// With Idempotency-Key, mutating POST retries on 503 and succeeds.
		attempts.Store(0)
		reqWithKey, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://mutating.example.com/v1", bytes.NewReader([]byte(`{}`)))
		reqWithKey.Header.Set("Idempotency-Key", "idem-key-123")
		body, status, err := DoWithResilience(context.Background(), client, reqWithKey, DoConfig{
			Op:       "mutating post with key",
			Breakers: NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5}),
			Retry:    retryCfg,
		})
		if err != nil || status != http.StatusOK || string(body) != `{"ok":true}` || attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts with Idempotency-Key on 503, got attempts=%d status=%d err=%v", attempts.Load(), status, err)
		}
	})
}

func TestDoWithResilience_SynctestMutatingDoesNotRetry502OrNonReplayable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("bad gateway")),
				}, nil
			}),
		}

		breakers := NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://mutating.example.com/v1", bytes.NewReader([]byte(`{}`)))
		_, _, err := DoWithResilience(context.Background(), client, req, DoConfig{
			Op:       "mutating post",
			Breakers: breakers,
			Retry: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   50 * time.Millisecond,
				MaxDelay:    time.Second,
				RandFloat64: func() float64 { return 0.5 },
			},
		})
		if err == nil || attempts.Load() != 1 {
			t.Fatalf("expected single attempt failure on mutating 502, got attempts=%d err=%v", attempts.Load(), err)
		}

		// Non-replayable body (GetBody == nil) must not retry even on 429.
		attempts.Store(0)
		client429 := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				attempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("rate limited")),
				}, nil
			}),
		}
		nonReplayReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://mutating.example.com/v1", io.NopCloser(strings.NewReader(`{}`)))
		nonReplayReq.GetBody = nil
		_, _, err = DoWithResilience(context.Background(), client429, nonReplayReq, DoConfig{
			Op:       "non-replayable post",
			Breakers: NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5}),
			Retry: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   50 * time.Millisecond,
				MaxDelay:    time.Second,
				RandFloat64: func() float64 { return 0.5 },
			},
		})
		if err == nil || attempts.Load() != 1 {
			t.Fatalf("expected single attempt on non-replayable body, got attempts=%d err=%v", attempts.Load(), err)
		}
	})
}

func TestDoWithResilience_SynctestRetryAfterBoundedNoDoubleSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := attempts.Add(1)
				if n == 1 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Retry-After": []string{"9223372037"}},
						Body:       io.NopCloser(strings.NewReader("rate limited")),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("ok")),
				}, nil
			}),
		}

		maxDelay := 2 * time.Second
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://ratelimit.example.com/v1", bytes.NewReader([]byte(`{}`)))
		start := time.Now()
		body, status, err := DoWithResilience(context.Background(), client, req, DoConfig{
			Op:       "bounded retry-after",
			Breakers: NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5}),
			Retry: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   500 * time.Millisecond,
				MaxDelay:    maxDelay,
				Jitter:      resilience.JitterFull,
				RandFloat64: func() float64 { return 1.0 },
			},
		})
		elapsed := time.Since(start)
		if err != nil || status != http.StatusOK || string(body) != "ok" {
			t.Fatalf("unexpected result: status=%d body=%q err=%v", status, string(body), err)
		}
		if elapsed != maxDelay {
			t.Fatalf("expected exact bounded Retry-After wait == %v without double-sleep, got %v", maxDelay, elapsed)
		}
	})
}

func TestDoWithResilience_SynctestBreakerOpenHalfOpenCloseAnd4xxNonTripping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mode atomic.Int32 // 0 = 403, 1 = 503, 2 = 200
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch mode.Load() {
				case 0:
					return &http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("forbidden"))}, nil
				case 1:
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("unavailable"))}, nil
				default:
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
				}
			}),
		}

		breakers := NewTargetBreakers(resilience.BreakerConfig{
			FailureThreshold:  2,
			ResetTimeout:      5 * time.Second,
			HalfOpenMaxProbes: 1,
			SuccessThreshold:  1,
		})
		retryCfg := resilience.RetryConfig{
			MaxAttempts: 1,
			BaseDelay:   50 * time.Millisecond,
			MaxDelay:    time.Second,
			RandFloat64: func() float64 { return 0.5 },
		}

		// Consecutive 403s must NOT trip the breaker.
		for i := range 4 {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://breaker.example.com/item", nil)
			_, _, err := DoWithResilience(context.Background(), client, req, DoConfig{Op: "get item", Breakers: breakers, Retry: retryCfg})
			if errors.Is(err, resilience.ErrCircuitOpen) {
				t.Fatalf("iteration %d: 403 must not trip circuit breaker", i)
			}
		}

		// Two 503s trip the breaker.
		mode.Store(1)
		for range 2 {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://breaker.example.com/item", nil)
			_, _, _ = DoWithResilience(context.Background(), client, req, DoConfig{Op: "get item", Breakers: breakers, Retry: retryCfg})
		}

		// Next call must fail-closed with ErrCircuitOpen.
		reqOpen, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://breaker.example.com/item", nil)
		_, _, err := DoWithResilience(context.Background(), client, reqOpen, DoConfig{Op: "get item", Breakers: breakers, Retry: retryCfg})
		if !errors.Is(err, resilience.ErrCircuitOpen) {
			t.Fatalf("expected ErrCircuitOpen, got %v", err)
		}

		// Different target remains unaffected.
		mode.Store(2)
		reqOther, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://other.example.com/item", nil)
		_, status, err := DoWithResilience(context.Background(), client, reqOther, DoConfig{Op: "get other", Breakers: breakers, Retry: retryCfg})
		if err != nil || status != http.StatusOK {
			t.Fatalf("other target failed: status=%d err=%v", status, err)
		}

		// Advance virtual time past ResetTimeout for half-open probe recovery.
		time.Sleep(6 * time.Second)
		reqProbe, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://breaker.example.com/item", nil)
		body, status, err := DoWithResilience(context.Background(), client, reqProbe, DoConfig{Op: "get item", Breakers: breakers, Retry: retryCfg})
		if err != nil || status != http.StatusOK || string(body) != "ok" {
			t.Fatalf("half-open recovery failed: status=%d body=%q err=%v", status, string(body), err)
		}
	})
}

func TestDoWithResilience_SynctestContextCancelDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("busy")),
				}, nil
			}),
		}

		breakers := NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 2})
		ctx, cancel := context.WithCancel(context.Background())

		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://cancel.example.com/item", nil)
		_, _, err := DoWithResilience(ctx, client, req, DoConfig{
			Op:       "cancel test",
			Breakers: breakers,
			Retry: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   500 * time.Millisecond,
				MaxDelay:    2 * time.Second,
				RandFloat64: func() float64 { return 1.0 },
			},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}

		// context.Canceled must not trip the breaker.
		b, _ := breakers.Get("https://cancel.example.com/item")
		if b.State() != resilience.StateClosed {
			t.Fatalf("expected breaker StateClosed after context.Canceled, got %v", b.State())
		}
	})
}

func TestDoWithResilience_RejectsInsecureEndpoints(t *testing.T) {
	for _, rawURL := range []string{"http://remote.example/api", "http://127.0.0.2:8080/api"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequestWithContext(%q): %v", rawURL, err)
		}
		_, _, err = DoWithResilience(context.Background(), nil, req, DoConfig{Op: "ssrf check"})
		if !errors.Is(err, ErrInsecureEndpoint) {
			t.Fatalf("DoWithResilience(%q) = %v, want ErrInsecureEndpoint", rawURL, err)
		}
	}
}

func TestDoWithResilience_NilContextReturnsErrNilContext(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/item", nil)
	//nolint:staticcheck // SA1012: intentionally testing nil context guard
	_, _, err := DoWithResilience(nil, nil, req, DoConfig{Op: "nil ctx"})
	if !errors.Is(err, resilience.ErrNilContext) {
		t.Fatalf("expected resilience.ErrNilContext, got %v", err)
	}
}

func TestDoWithResilience_SanitizesURLErrorQueryParams(t *testing.T) {
	innerErr := errors.New("connection reset")
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{
				Op:  "Get",
				URL: "https://api.example.com/oauth?code=sensitive-query-value",
				Err: innerErr,
			}
		}),
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/oauth?code=sensitive-query-value", nil)
	_, _, err := DoWithResilience(context.Background(), client, req, DoConfig{
		Op:       "sanitize url error",
		Breakers: NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 5}),
		Retry:    resilience.RetryConfig{MaxAttempts: 1},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, innerErr) {
		t.Fatalf("expected wrapped innerErr, got %v", err)
	}
	if strings.Contains(err.Error(), "sensitive-query-value") {
		t.Fatalf("error leaked sensitive query param: %v", err)
	}
}

func TestBreakerKey_Canonicalization(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://API.GitHub.COM:443/app/installations", "https://api.github.com"},
		{"https://api.github.com./app/installations", "https://api.github.com"},
		{"https://api.github.com:8443/app/installations", "https://api.github.com:8443"},
		{"http://localhost:80/api", "http://localhost"},
		{"http://127.0.0.1:8080/api", "http://127.0.0.1:8080"},
		{"http://[::1]:80/api", "http://[::1]"},
		{"http://[::1]:8080/api", "http://[::1]:8080"},
	}
	for _, tc := range cases {
		if got := BreakerKey(tc.url); got != tc.want {
			t.Fatalf("BreakerKey(%q) = %q, want %q", tc.url, got, tc.want)
		}
	}
}

func TestTargetBreakers_CapAndEviction(t *testing.T) {
	tb := NewTargetBreakers(resilience.BreakerConfig{FailureThreshold: 1, ResetTimeout: time.Minute})

	// Open the first breaker so it should be preserved over closed LRU breakers.
	openURL := "https://open-target.example.com/api"
	openBreaker, err := tb.Get(openURL)
	if err != nil {
		t.Fatalf("tb.Get(openURL): %v", err)
	}
	_ = openBreaker.Do(context.Background(), func(context.Context) error {
		return errors.New("boom")
	})
	if openBreaker.State() != resilience.StateOpen {
		t.Fatalf("expected openBreaker StateOpen, got %v", openBreaker.State())
	}

	// Fill up to maxTargetBreakers with closed entries.
	for i := 1; i < maxTargetBreakers; i++ {
		if _, err := tb.Get(fmt.Sprintf("https://target-%d.example.com/api", i)); err != nil {
			t.Fatalf("tb.Get(%d): %v", i, err)
		}
	}

	// Adding one more must cap map size at maxTargetBreakers and preserve openBreaker.
	if _, err := tb.Get("https://overflow.example.com/api"); err != nil {
		t.Fatalf("tb.Get(overflow): %v", err)
	}

	tb.mu.Lock()
	total := len(tb.breakers)
	_, openStillPresent := tb.breakers[BreakerKey(openURL)]
	tb.mu.Unlock()

	if total != maxTargetBreakers {
		t.Fatalf("len(tb.breakers) = %d, want %d", total, maxTargetBreakers)
	}
	if !openStillPresent {
		t.Fatal("expected open breaker to be preserved over closed LRU entries")
	}
}

func TestParseRetryAfter_OverflowAndBounds(t *testing.T) {
	maxDelay := 2 * time.Second
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"9223372037", maxDelay},
		{"18446744074", maxDelay},
		{"99999999999999999999999", maxDelay},
		{"1", time.Second},
		{"0", 0},
		{"-1", 0},
		{"abc", 0},
		{"", 0},
	}
	for _, tc := range cases {
		if got := parseRetryAfter(tc.header, maxDelay); got != tc.want {
			t.Fatalf("parseRetryAfter(%q, %v) = %v, want %v", tc.header, maxDelay, got, tc.want)
		}
	}
}

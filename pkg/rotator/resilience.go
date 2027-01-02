package rotator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/kit/resilience"
)

const (
	defaultBreakerFailureThreshold  = 5
	defaultBreakerResetTimeout      = 30 * time.Second
	defaultBreakerHalfOpenMaxProbes = 1
	defaultBreakerSuccessThreshold  = 1
	defaultRetryMaxAttempts         = 3
	defaultRetryBaseDelay           = 100 * time.Millisecond
	defaultRetryMaxDelay            = 2 * time.Second
	maxDrainBodyBytes               = 4096
	maxTargetBreakers               = 256
)

// HTTPStatusError represents an unexpected HTTP status code from an upstream rotator endpoint.
type HTTPStatusError struct {
	Op         string
	StatusCode int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string {
	if e.Op == "" {
		return fmt.Sprintf("rotator request failed with status %d", e.StatusCode)
	}
	return fmt.Sprintf("%s failed with status %d", e.Op, e.StatusCode)
}

type breakerEntry struct {
	breaker  *resilience.Breaker
	lastUsed uint64
}

// TargetBreakers manages per-target circuit breakers keyed by canonicalized scheme://host[:port].
type TargetBreakers struct {
	mu       sync.Mutex
	cfg      resilience.BreakerConfig
	breakers map[string]*breakerEntry
	seq      uint64
}

// NewTargetBreakers constructs a per-target breaker registry using cfg as a template.
func NewTargetBreakers(cfg resilience.BreakerConfig) *TargetBreakers {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaultBreakerFailureThreshold
	}
	if cfg.ResetTimeout <= 0 {
		cfg.ResetTimeout = defaultBreakerResetTimeout
	}
	if cfg.HalfOpenMaxProbes <= 0 {
		cfg.HalfOpenMaxProbes = defaultBreakerHalfOpenMaxProbes
	}
	if cfg.SuccessThreshold <= 0 {
		cfg.SuccessThreshold = defaultBreakerSuccessThreshold
	}
	if cfg.ShouldTrip == nil {
		cfg.ShouldTrip = shouldTripRotatorBreaker
	}
	return &TargetBreakers{
		cfg:      cfg,
		breakers: make(map[string]*breakerEntry),
	}
}

var defaultTargetBreakers = NewTargetBreakers(resilience.BreakerConfig{})

// DefaultTargetBreakers returns the shared per-target circuit breaker registry for rotators.
func DefaultTargetBreakers() *TargetBreakers {
	return defaultTargetBreakers
}

// BreakerKey normalizes a target URL into a canonical scheme://hostname[:non-default-port] key.
func BreakerKey(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "default"
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "default"
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]"
	}
	return scheme + "://" + host
}

// Get returns the circuit breaker for the given target URL, creating it on first use
// and evicting the least-recently-used closed entry if the cap is reached.
func (tb *TargetBreakers) Get(rawURL string) (*resilience.Breaker, error) {
	key := BreakerKey(rawURL)
	tb.mu.Lock()
	defer tb.mu.Unlock()

	tb.seq++
	if entry, ok := tb.breakers[key]; ok {
		entry.lastUsed = tb.seq
		return entry.breaker, nil
	}

	if len(tb.breakers) >= maxTargetBreakers {
		tb.evictOneLocked()
	}

	b, err := resilience.NewBreaker(tb.cfg)
	if err != nil {
		return nil, err
	}
	tb.breakers[key] = &breakerEntry{breaker: b, lastUsed: tb.seq}
	return b, nil
}

func (tb *TargetBreakers) evictOneLocked() {
	var (
		victimKey      string
		victimLastUsed uint64
		foundClosed    bool
	)
	for k, e := range tb.breakers {
		isClosed := e.breaker.State() == resilience.StateClosed
		if isClosed && (!foundClosed || e.lastUsed < victimLastUsed) {
			victimKey = k
			victimLastUsed = e.lastUsed
			foundClosed = true
			continue
		}
		if !foundClosed && (victimKey == "" || e.lastUsed < victimLastUsed) {
			victimKey = k
			victimLastUsed = e.lastUsed
		}
	}
	if victimKey != "" {
		delete(tb.breakers, victimKey)
	}
}

// DoConfig configures resilient bounded HTTP execution for rotator requests.
type DoConfig struct {
	Op               string
	Breakers         *TargetBreakers
	Retry            resilience.RetryConfig
	MaxBodyBytes     int64
	ExpectedStatuses []int
}

// DefaultRetryConfig returns the standard jittered exponential backoff configuration for rotators.
func DefaultRetryConfig() resilience.RetryConfig {
	return resilience.RetryConfig{
		MaxAttempts: defaultRetryMaxAttempts,
		BaseDelay:   defaultRetryBaseDelay,
		MaxDelay:    defaultRetryMaxDelay,
		Jitter:      resilience.JitterFull,
	}
}

// DoWithResilience executes req through a per-target circuit breaker and jittered retry loop,
// enforcing HTTPS/loopback validation, bounded body reads, connection draining, and rotation-safe idempotency rules.
func DoWithResilience(ctx context.Context, client *http.Client, req *http.Request, cfg DoConfig) ([]byte, int, error) {
	prep, err := prepareResilientCall(ctx, client, req, cfg)
	if err != nil {
		return nil, 0, err
	}

	var (
		respBytes  []byte
		statusCode int
		attempt    int
	)

	err = resilience.Retry(ctx, prep.retryCfg, func(err error) bool {
		return attempt < prep.retryCfg.MaxAttempts && prep.isTransient(err)
	}, func(rCtx context.Context) error {
		for {
			curAttempt := attempt
			attempt++
			body, code, attemptErr := executeResilientAttempt(rCtx, prep.client, prep.breaker, req, cfg, prep.retryCfg.MaxDelay, prep.maxBody, curAttempt)
			if attemptErr == nil {
				respBytes = body
				statusCode = code
				return nil
			}
			// When Retry-After is present on a transient response, wait min(Retry-After, MaxDelay)
			// directly without stacking resilience.Retry's exponential backoff on top.
			if delay, ok := retryAfterWait(attemptErr, attempt, prep.retryCfg.MaxAttempts, prep.isTransient); ok {
				if waitErr := waitContext(rCtx, delay); waitErr != nil {
					return waitErr
				}
				continue
			}
			return attemptErr
		}
	})

	if err != nil {
		return nil, 0, err
	}
	return respBytes, statusCode, nil
}

type preparedResilientCall struct {
	client      *http.Client
	breaker     *resilience.Breaker
	retryCfg    resilience.RetryConfig
	maxBody     int64
	isTransient func(error) bool
}

func prepareResilientCall(ctx context.Context, client *http.Client, req *http.Request, cfg DoConfig) (preparedResilientCall, error) {
	if ctx == nil {
		return preparedResilientCall{}, resilience.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return preparedResilientCall{}, err
	}
	if req == nil || req.URL == nil {
		return preparedResilientCall{}, fmt.Errorf("rotator request and URL are required")
	}
	if err := ValidateHTTPSOrLoopback(req.URL.String()); err != nil {
		return preparedResilientCall{}, err
	}
	if client == nil {
		client = NewHTTPClient(0)
	}

	breakers := cfg.Breakers
	if breakers == nil {
		breakers = defaultTargetBreakers
	}
	breaker, err := breakers.Get(req.URL.String())
	if err != nil {
		return preparedResilientCall{}, err
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = MaxResponseBytes
	}

	idempotent := isIdempotentMethod(req.Method)
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	hasIdempotencyKey := strings.TrimSpace(req.Header.Get("Idempotency-Key")) != ""
	return preparedResilientCall{
		client:      client,
		breaker:     breaker,
		retryCfg:    normalizeRetryConfig(cfg.Retry),
		maxBody:     maxBody,
		isTransient: makeTransientClassifier(idempotent, replayable, hasIdempotencyKey),
	}, nil
}

func retryAfterWait(attemptErr error, attempt, maxAttempts int, isTransient func(error) bool) (time.Duration, bool) {
	statusErr, ok := errors.AsType[*HTTPStatusError](attemptErr)
	if !ok || statusErr.RetryAfter <= 0 || attempt >= maxAttempts || !isTransient(attemptErr) {
		return 0, false
	}
	return statusErr.RetryAfter, true
}

func executeResilientAttempt(
	ctx context.Context,
	client *http.Client,
	breaker *resilience.Breaker,
	req *http.Request,
	cfg DoConfig,
	maxDelay time.Duration,
	maxBody int64,
	curAttempt int,
) ([]byte, int, error) {
	var (
		respBytes  []byte
		statusCode int
	)
	doErr := breaker.Do(ctx, func(bCtx context.Context) error {
		attemptReq, reqErr := cloneAttemptRequest(bCtx, req, curAttempt)
		if reqErr != nil {
			return reqErr
		}

		// #nosec G704 - Endpoint is validated by rotator ValidateHTTPSOrLoopback policy before execution
		resp, reqDoErr := client.Do(attemptReq)
		if reqDoErr != nil {
			return sanitizeTransportError(reqDoErr)
		}

		if !statusExpected(resp.StatusCode, cfg.ExpectedStatuses) {
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), maxDelay)
			drainAndClose(resp.Body)
			return &HTTPStatusError{
				Op:         cfg.Op,
				StatusCode: resp.StatusCode,
				RetryAfter: retryAfter,
			}
		}

		body, readErr := ReadBoundedBody(resp.Body, maxBody)
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		respBytes = body
		statusCode = resp.StatusCode
		return nil
	})
	if doErr != nil {
		return nil, 0, doErr
	}
	return respBytes, statusCode, nil
}

func normalizeRetryConfig(cfg resilience.RetryConfig) resilience.RetryConfig {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultRetryMaxAttempts
	}
	if cfg.BaseDelay <= 0 {
		cfg.BaseDelay = defaultRetryBaseDelay
	}
	if cfg.MaxDelay <= 0 {
		cfg.MaxDelay = defaultRetryMaxDelay
	}
	return cfg
}

func cloneAttemptRequest(ctx context.Context, req *http.Request, attempt int) (*http.Request, error) {
	if attempt == 0 {
		return req.Clone(ctx), nil
	}
	cloned := req.Clone(ctx)
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return nil, fmt.Errorf("request body is not replayable")
		}
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("failed to replay request body: %w", err)
		}
		cloned.Body = body
	}
	return cloned, nil
}

func isIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func statusExpected(code int, expected []int) bool {
	if len(expected) == 0 {
		return code == http.StatusOK
	}
	for _, want := range expected {
		if code == want {
			return true
		}
	}
	return false
}

func makeTransientClassifier(idempotent, replayable, hasIdempotencyKey bool) func(error) bool {
	return func(err error) bool {
		if err == nil || !replayable {
			return false
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, resilience.ErrCircuitOpen) {
			return false
		}
		if statusErr, ok := errors.AsType[*HTTPStatusError](err); ok {
			if idempotent {
				return resilience.IsTransientHTTPStatus(statusErr.StatusCode)
			}
			// Mutating rotation calls retry on 429, and on 503 only when Idempotency-Key is set.
			if statusErr.StatusCode == http.StatusTooManyRequests {
				return true
			}
			return hasIdempotencyKey && statusErr.StatusCode == http.StatusServiceUnavailable
		}
		if !idempotent {
			return false
		}
		if errors.Is(err, ErrInsecureEndpoint) ||
			errors.Is(err, ErrRedirectBlocked) ||
			errors.Is(err, ErrResponseTooLarge) ||
			errors.Is(err, ErrInvalidResponseLimit) {
			return false
		}
		return true
	}
}

func shouldTripRotatorBreaker(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if statusErr, ok := errors.AsType[*HTTPStatusError](err); ok {
		return statusErr.StatusCode == http.StatusTooManyRequests ||
			statusErr.StatusCode >= http.StatusInternalServerError
	}
	if errors.Is(err, ErrInsecureEndpoint) ||
		errors.Is(err, ErrRedirectBlocked) ||
		errors.Is(err, ErrResponseTooLarge) ||
		errors.Is(err, ErrInvalidResponseLimit) {
		return false
	}
	return true
}

func parseRetryAfter(val string, maxDelay time.Duration) time.Duration {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0
	}
	secs, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(s, "-") {
			if maxDelay > 0 {
				return maxDelay
			}
			return time.Duration(math.MaxInt64)
		}
		return 0
	}
	if secs <= 0 {
		return 0
	}
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if secs > maxSeconds {
		secs = maxSeconds
	}
	if maxDelay > 0 {
		maxSecs := int64(maxDelay / time.Second)
		if secs > maxSecs {
			return maxDelay
		}
		d := time.Duration(secs) * time.Second
		if d > maxDelay {
			return maxDelay
		}
		return d
	}
	return time.Duration(secs) * time.Second
}

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var op string
	cur := err
	for {
		uErr, ok := errors.AsType[*url.Error](cur)
		if !ok || uErr.Err == nil {
			break
		}
		if uErr.Op != "" {
			op = uErr.Op
		}
		cur = uErr.Err
	}
	if op != "" {
		return fmt.Errorf("%s request failed: %w", op, cur)
	}
	return cur
}

func waitContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(body, maxDrainBodyBytes)); err != nil {
		_ = body.Close()
		return
	}
	_ = body.Close()
}

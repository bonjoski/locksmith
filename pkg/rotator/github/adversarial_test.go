package githubrotator

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/rotator"
)

func newOversizedGitHubServer(t *testing.T, status int, size int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		chunk := bytes.Repeat([]byte("y"), 64*1024)
		remaining := size
		for remaining > 0 {
			n := int64(len(chunk))
			if remaining < n {
				n = remaining
			}
			_, _ = w.Write(chunk[:n])
			remaining -= n
		}
	}))
}

func TestAdversarial_AppInstallationTokenOversizedResponse(t *testing.T) {
	srv := newOversizedGitHubServer(t, http.StatusCreated, rotator.MaxResponseBytes+1024)
	defer srv.Close()

	t.Setenv("GITHUB_APP_CLIENT_ID", "Iv1.clientid")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", testRSAPrivateKeyPEM(t))

	r := NewAppInstallationTokenRotator()
	_, err := r.Rotate(t.Context(), rotator.RotationInput{
		Timeout: 5 * time.Second,
		Selector: rotator.RotationSelector{
			OwnerApplication: "github",
			SecretType:       "token",
			SourceURL:        srv.URL + "/app/installations/123456/access_tokens",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_DiscoverInstallationIDOversizedResponse(t *testing.T) {
	srv := newOversizedGitHubServer(t, http.StatusOK, rotator.MaxListResponseBytes+1024)
	defer srv.Close()

	_, err := discoverInstallationID(t.Context(), &http.Client{Timeout: 5 * time.Second}, "jwt", srv.URL, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized installations response error, got %v", err)
	}
}

func TestAdversarial_FGPATReplaceOversizedResponse(t *testing.T) {
	srv := newOversizedGitHubServer(t, http.StatusCreated, rotator.MaxResponseBytes+1024)
	defer srv.Close()

	r := NewFGPATReplaceRotator()
	_, err := r.Rotate(t.Context(), rotator.RotationInput{
		Key:          "github/pat",
		CurrentValue: []byte("github_pat_old"),
		Timeout:      5 * time.Second,
		Selector: rotator.RotationSelector{
			OwnerApplication: "github",
			SecretType:       "token",
			SourceURL:        srv.URL,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_OAuthResetOversizedResponse(t *testing.T) {
	srv := newOversizedGitHubServer(t, http.StatusOK, rotator.MaxResponseBytes+1024)
	defer srv.Close()

	t.Setenv("GITHUB_CLIENT_SECRET", "super-secret")

	r := NewOAuthResetRotator()
	_, err := r.Rotate(t.Context(), rotator.RotationInput{
		CurrentValue: []byte("gho_old"),
		Timeout:      5 * time.Second,
		Selector: rotator.RotationSelector{
			OwnerApplication: "github",
			SecretType:       "oauth_token",
			SourceURL:        srv.URL + "/applications/Iv1.client/token",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_ReadBoundedInvalidLimit(t *testing.T) {
	for _, limit := range []int64{0, -1, math.MaxInt64} {
		if _, err := rotator.ReadBoundedBody(strings.NewReader("ok"), limit); err == nil {
			t.Errorf("expected ReadBoundedBody to fail closed for limit=%d", limit)
		}
	}
}

package gitlabrotator

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/rotator"
)

func newOversizedGitLabServer(t *testing.T, size int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("x"), 64*1024)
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

func TestAdversarial_PATSelfRotateOversizedResponse(t *testing.T) {
	srv := newOversizedGitLabServer(t, rotator.MaxResponseBytes+1024)
	defer srv.Close()

	r := NewPATSelfRotateRotator()
	_, err := r.Rotate(t.Context(), rotator.RotationInput{
		CurrentValue: []byte("glpat-old"),
		Timeout:      5 * time.Second,
		Selector: rotator.RotationSelector{
			OwnerApplication: "gitlab",
			SecretType:       "token",
			SourceURL:        srv.URL,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_OAuthRefreshOversizedResponse(t *testing.T) {
	srv := newOversizedGitLabServer(t, rotator.MaxResponseBytes+1024)
	defer srv.Close()

	r := NewOAuthRefreshRotator()
	_, err := r.Rotate(t.Context(), rotator.RotationInput{
		Timeout: 5 * time.Second,
		Selector: rotator.RotationSelector{
			OwnerApplication: "gitlab",
			SecretType:       "oauth_token",
			SourceURL:        srv.URL,
			Metadata: map[string]string{
				"gitlab_refresh_token": "refresh-abc",
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_HTTPSGuardRejectsLookalikeAndQueryBypass(t *testing.T) {
	badURLs := []string{
		"http://attacker.example/?x=://localhost",
		"http://localhost@attacker.example",
		"http://localhost.attacker.example",
		"http://127.0.0.1.attacker.example",
	}
	patRot := NewPATSelfRotateRotator()
	oauthRot := NewOAuthRefreshRotator()
	for _, u := range badURLs {
		if _, err := patRot.Rotate(t.Context(), rotator.RotationInput{
			CurrentValue: []byte("glpat-old"),
			Timeout:      time.Second,
			Selector:     rotator.RotationSelector{OwnerApplication: "gitlab", SecretType: "token", SourceURL: u},
		}); err == nil {
			t.Errorf("PATSelfRotateRotator accepted insecure URL %q", u)
		}
		if _, err := oauthRot.Rotate(t.Context(), rotator.RotationInput{
			Timeout: time.Second,
			Selector: rotator.RotationSelector{
				OwnerApplication: "gitlab",
				SecretType:       "oauth_token",
				SourceURL:        u,
				Metadata:         map[string]string{"gitlab_refresh_token": "refresh-abc"},
			},
		}); err == nil {
			t.Errorf("OAuthRefreshRotator accepted insecure URL %q", u)
		}
	}
}

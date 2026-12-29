package locksmith

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/rotator"
)

func TestAdversarial_URLJSONRotatorOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("z"), 64*1024)
		remaining := rotator.MaxResponseBytes + 1024
		for remaining > 0 {
			n := int64(len(chunk))
			if remaining < n {
				n = remaining
			}
			_, _ = w.Write(chunk[:n])
			remaining -= n
		}
	}))
	defer srv.Close()

	h := &urlJSONRotator{}
	_, err := h.Rotate(t.Context(), rotator.RotationInput{
		Key:     "test/secret",
		Timeout: 5 * time.Second,
		Selector: rotator.RotationSelector{
			SourceURL: srv.URL,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

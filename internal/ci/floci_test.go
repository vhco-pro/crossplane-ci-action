package ci

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFlociEndpoint(t *testing.T) {
	tests := []struct {
		name, out, want string
	}{
		{"loopback", "127.0.0.1:49153\n", "http://127.0.0.1:49153"},
		{"all interfaces", "0.0.0.0:49153\n", ""},
		{"external", "192.0.2.1:49153\n", ""},
		{"extra binding", "127.0.0.1:49153\n0.0.0.0:49153\n", ""},
		{"hostname", "localhost:49153\n", ""},
		{"zero port", "127.0.0.1:0\n", ""},
		{"port out of range", "127.0.0.1:65536\n", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := flociEndpoint(tt.out)
			if got != tt.want || (err != nil) != (tt.want == "") {
				t.Errorf("flociEndpoint(%q) = %q, %v; want %q", tt.out, got, err, tt.want)
			}
		})
	}
}

func TestWaitForFloci(t *testing.T) {
	tests := []struct {
		name      string
		readyAt   int32 // zero means never
		wantCalls int32
		wantErr   bool
	}{
		{"becomes ready", 3, 3, false},
		{"gives up", 0, 5, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/_floci/health" {
					t.Errorf("path = %q", r.URL.Path)
				}
				if n := calls.Add(1); tt.readyAt == 0 || n < tt.readyAt {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			defer srv.Close()

			err := waitForFloci(t.Context(), srv.URL, 5, time.Millisecond)
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if got := calls.Load(); got != tt.wantCalls {
				t.Errorf("calls = %d, want %d", got, tt.wantCalls)
			}
		})
	}
}

func TestWaitForFlociCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if err := waitForFloci(ctx, srv.URL, 5, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

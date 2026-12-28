package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want it to contain %q", err, want)
	}
}

func wantExecutable(t *testing.T, file, content string) {
	t.Helper()
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Errorf("content = %q, want %q", got, content)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v, want 0755", info.Mode().Perm())
	}
}

func TestParseTools(t *testing.T) {
	digest := strings.Repeat("a", 64)
	record := func(name, url, sha string) string {
		return fmt.Sprintf("%s: {url: %q, sha256: %q}\n", name, url, sha)
	}
	const good = "https://example.com/helm"
	tests := map[string]struct{ yaml, want string }{
		"valid":            {record("helm", good, digest), ""},
		"missing digest":   {fmt.Sprintf("helm: {url: %q}\n", good), "sha256 must be"},
		"short digest":     {record("helm", good, digest[1:]), "sha256 must be"},
		"non-hex digest":   {record("helm", good, "g"+digest[1:]), "sha256 must be"},
		"uppercase digest": {record("helm", good, strings.ToUpper(digest)), "sha256 must be"},
		"prefixed digest":  {record("helm", good, "sha256:"+digest), "sha256 must be"},
		"newline digest":   {record("helm", good, digest+"\n"), "sha256 must be"},
		"http url":         {record("helm", "http://example.com/helm", digest), "must be https"},
		"credentials":      {record("helm", "https://u:p@example.com/helm", digest), "must be https"},
		"path in name":     {record("../helm", good, digest), "invalid name"},
		"reserved name":    {record("engine", good, digest), "reserved"},
		"unknown field":    {"helm: {url: x, sha: y}\n", "not found"},
		"duplicate tool":   {record("helm", good, digest) + record("helm", good, digest), "already defined"},
		"second document":  {record("helm", good, digest) + "---\n{}\n", "one YAML document"},
		"empty map":        {"{}\n", "no tools"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseTools([]byte(tc.yaml))
			wantError(t, err, tc.want)
		})
	}
}

func TestReusePinnedExecutables(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("RUNNER_ENVIRONMENT", "self-hosted")
	t.Setenv("CROSSPLANE_ENGINE", filepath.Join(bin, "crossplane-engine"))
	for _, name := range []string{"trivy", "crossplane-engine"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("verified"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("verified")))
	t.Setenv("ENGINE_SHA256", sum)
	tools := map[string]tool{
		"trivy": {URL: "https://example.invalid/trivy.tar.gz", SHA256: strings.Repeat("a", 64), BinarySHA256: sum},
	}
	dir := t.TempDir()
	if err := installAll(t.Context(), dir, tools, "pinned-engine"); err != nil {
		t.Fatal(err)
	}
	wantExecutable(t, filepath.Join(dir, "trivy"), "verified")
	wantExecutable(t, filepath.Join(dir, "engine"), "verified")
}

func TestReuseRejectsMismatchedBinary(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("RUNNER_ENVIRONMENT", "self-hosted")
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("wrong"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "kubectl")
	reused, err := reuseExecutable("kubectl", dest, strings.Repeat("a", 64))
	if err != nil || reused {
		t.Fatalf("mismatch should fall back to download, got %v, %v", reused, err)
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("mismatched executable was staged")
	}
}

func TestReuseIsLimitedToSelfHostedRunners(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("RUNNER_ENVIRONMENT", "github-hosted")
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("verified"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("verified")))
	reused, err := reuseExecutable("kubectl", filepath.Join(t.TempDir(), "kubectl"), sum)
	if err != nil || reused {
		t.Fatalf("hosted runners must use the pinned download, got %v, %v", reused, err)
	}
}

func TestEngineImage(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("a", 64)
	tests := map[string]struct{ enabled, image, want string }{
		"disabled ignores image": {"false", "bad image", ""},
		"unset":                  {"", "", ""},
		"unknown switch":         {"yes", "crossplane/crossplane" + digest, "INSTALL_ENGINE"},
		"pinned":                 {"true", "xpkg.crossplane.io/crossplane/crossplane" + digest, ""},
		"port, tag and digest":   {"true", "localhost:5000/a/b_c:v2.0.0" + digest, ""},
		"missing":                {"true", "", "ENGINE_IMAGE"},
		"tag only":               {"true", "crossplane/crossplane:v2.0.0", "ENGINE_IMAGE"},
		"short digest":           {"true", "crossplane/crossplane" + digest[:70], "ENGINE_IMAGE"},
		"bare digest":            {"true", digest[1:], "ENGINE_IMAGE"},
		"flag injection":         {"true", "--privileged" + digest, "ENGINE_IMAGE"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := engineImage(tc.enabled, tc.image)
			wantError(t, err, tc.want)
			want := ""
			if err == nil && tc.enabled == "true" {
				want = tc.image
			}
			if got != want {
				t.Errorf("image = %q, want %q", got, want)
			}
		})
	}
}

type entry struct {
	name string
	kind byte
	body string
}

func tarGz(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		header := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0o600, Size: int64(len(e.body))}
		if e.kind == tar.TypeSymlink || e.kind == tar.TypeLink {
			header.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtract(t *testing.T) {
	const reg = tar.TypeReg
	tests := map[string]struct {
		entries []entry
		want    string
	}{
		"top level": {[]entry{{"README", reg, "x"}, {"helm", reg, "binary"}}, ""},
		"nested":    {[]entry{{"helm/", tar.TypeDir, ""}, {"helm/helm", reg, "binary"}}, ""},
		"similar":   {[]entry{{"helm.txt", reg, "x"}, {"xhelm", reg, "x"}, {"Helm", reg, "x"}}, "no regular file"},
		"symlink":   {[]entry{{"helm", tar.TypeSymlink, ""}}, "no regular file"},
		"hard link": {[]entry{{"helm", tar.TypeLink, ""}}, "no regular file"},
		"directory": {[]entry{{"helm/", tar.TypeDir, ""}}, "no regular file"},
		"traversal": {[]entry{{"../helm", reg, "x"}}, "unsafe archive path"},
		"absolute":  {[]entry{{"/bin/helm", reg, "x"}}, "unsafe archive path"},
		"duplicate": {[]entry{{"a/helm", reg, "x"}, {"b/helm", reg, "y"}}, "more than one"},
		"empty":     {[]entry{{"helm", reg, ""}}, "file is empty"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "helm")
			err := extract(bytes.NewReader(tarGz(t, tc.entries)), "helm", dest)
			wantError(t, err, tc.want)
			if tc.want == "" {
				wantExecutable(t, dest, "binary")
			}
		})
	}
}

func TestExtractTruncated(t *testing.T) {
	data := tarGz(t, []entry{{"helm", tar.TypeReg, "binary"}})
	err := extract(bytes.NewReader(data[:len(data)/2]), "helm", filepath.Join(t.TempDir(), "helm"))
	wantError(t, err, "unexpected EOF")
}

func TestInstallTool(t *testing.T) {
	oldDelay := retryDelay
	retryDelay = time.Millisecond
	t.Cleanup(func() { retryDelay = oldDelay })

	archive := string(tarGz(t, []entry{{"bin/helm", tar.TypeReg, "binary"}}))
	tests := map[string]struct {
		path     string
		body     string
		failures int
		status   int
		badSum   bool
		want     string
		requests int
	}{
		"raw":             {path: "/helm", body: "binary", requests: 1},
		"archive":         {path: "/helm.tar.gz", body: archive, requests: 1},
		"recovers":        {path: "/helm", body: "binary", failures: 2, status: 503, requests: 3},
		"gives up":        {path: "/helm", failures: 99, status: 503, want: "503", requests: maxAttempts},
		"not found":       {path: "/helm", failures: 99, status: 404, want: "404", requests: 1},
		"http redirect":   {path: "/helm", failures: 99, status: 302, want: "redirect refused", requests: 1},
		"digest mismatch": {path: "/helm.tar.gz", body: archive, badSum: true, want: "sha256 mismatch", requests: 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests++
				if requests <= tc.failures {
					w.Header().Set("Location", "http://example.invalid/helm")
					w.WriteHeader(tc.status)
					return
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := server.Client()
			client.CheckRedirect = checkRedirect

			sum := sha256.Sum256([]byte(tc.body))
			if tc.badSum {
				sum[0] ^= 0xff
			}
			stage := t.TempDir()
			record := tool{URL: server.URL + tc.path, SHA256: hex.EncodeToString(sum[:])}
			err := installTool(t.Context(), client, stage, "helm", record)
			wantError(t, err, tc.want)
			if requests != tc.requests {
				t.Errorf("requests = %d, want %d", requests, tc.requests)
			}
			dest := filepath.Join(stage, "helm")
			if tc.want == "" {
				wantExecutable(t, dest, "binary")
			} else if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("tool exists after failure: %v", err)
			}
		})
	}
}

func TestCopyEngineAlwaysRemovesContainer(t *testing.T) {
	for _, failing := range []string{"none", "create", "cp", "rm"} {
		t.Run("failing "+failing, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dest := filepath.Join(t.TempDir(), engineName)
			var calls []string
			var created, removed string
			docker := func(ctx context.Context, args ...string) error {
				calls = append(calls, args[0])
				switch args[0] {
				case "create":
					created = args[slices.Index(args, "--name")+1]
				case "rm":
					removed = args[len(args)-1]
					if ctx.Err() != nil {
						t.Error("cleanup ran with a cancelled context")
					}
				}
				if args[0] == failing {
					cancel()
					return errors.New(failing + " failed")
				}
				if args[0] == "cp" {
					return os.WriteFile(dest, []byte("binary"), 0o600)
				}
				return nil
			}

			err := copyEngine(ctx, docker, "image", dest)
			want := ""
			if failing != "none" {
				want = failing + " failed"
			}
			wantError(t, err, want)
			if calls[len(calls)-1] != "rm" || created == "" || removed != created {
				t.Errorf("calls = %v, created %q, removed %q", calls, created, removed)
			}
			if failing == "none" {
				wantExecutable(t, dest, "binary")
			}
		})
	}
}

// Command install downloads pinned CI tools into the directory named by TOOLS.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	engineName      = "engine"
	maxAttempts     = 4
	maxRedirects    = 10
	maxFileSize     = 1 << 30
	downloadTimeout = 5 * time.Minute
	cleanupTimeout  = time.Minute
)

//go:embed tools.yaml
var toolsYAML []byte

var (
	retryDelay  = 2 * time.Second
	errRedirect = errors.New("redirect refused")

	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?` +
		`(?:/[a-z0-9]+(?:(?:\.|_{1,2}|-+)[a-z0-9]+)*)*` +
		`(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[a-f0-9]{64}$`)
)

type tool struct {
	URL          string `yaml:"url"`
	SHA256       string `yaml:"sha256"`
	BinarySHA256 string `yaml:"binary_sha256"`
}

func (t tool) executableDigest() string {
	if isTarGz(t.URL) {
		return t.BinarySHA256
	}
	return t.SHA256
}

type dockerFunc func(ctx context.Context, args ...string) error

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "install:", err)
		os.Exit(1)
	}
}

func run() error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return fmt.Errorf("unsupported platform %s/%s: only linux/amd64 is supported", runtime.GOOS, runtime.GOARCH)
	}
	dir := os.Getenv("TOOLS")
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("TOOLS must be an absolute directory path, got %q", dir)
	}
	image, err := engineImage(os.Getenv("INSTALL_ENGINE"), os.Getenv("ENGINE_IMAGE"))
	if err != nil {
		return err
	}
	tools, err := parseTools(toolsYAML)
	if err != nil {
		return fmt.Errorf("tools.yaml: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return installAll(ctx, dir, tools, image)
}

// engineImage returns the validated image, or "" when the engine is not requested.
func engineImage(enabled, image string) (string, error) {
	switch enabled {
	case "", "false":
		return "", nil
	case "true":
	default:
		return "", fmt.Errorf("INSTALL_ENGINE must be true or false, got %q", enabled)
	}
	if !imagePattern.MatchString(image) {
		return "", fmt.Errorf("ENGINE_IMAGE must be pinned as name@sha256:<64 lowercase hex>, got %q", image)
	}
	return image, nil
}

func parseTools(data []byte) (map[string]tool, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var tools map[string]tool
	if err := decoder.Decode(&tools); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected exactly one YAML document")
	}
	if len(tools) == 0 {
		return nil, errors.New("no tools defined")
	}
	for name, t := range tools {
		if err := validateTool(name, t); err != nil {
			return nil, fmt.Errorf("tool %q: %w", name, err)
		}
	}
	return tools, nil
}

func validateTool(name string, t tool) error {
	if !namePattern.MatchString(name) {
		return errors.New("invalid name")
	}
	if name == engineName {
		return errors.New("name is reserved for the Crossplane engine")
	}
	if !sha256Pattern.MatchString(t.SHA256) {
		return fmt.Errorf("sha256 must be 64 lowercase hex characters, got %q", t.SHA256)
	}
	if isTarGz(t.URL) && !sha256Pattern.MatchString(t.BinarySHA256) {
		return errors.New("archive requires binary_sha256 for its extracted executable")
	}
	u, err := url.Parse(t.URL)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	return requireHTTPS(u)
}

func requireHTTPS(u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("url must be https with a host and no credentials, got %q", u.Redacted())
	}
	return nil
}

// installAll stages every file first, so a failed download or copy publishes nothing.
func installAll(ctx context.Context, dir string, tools map[string]tool, image string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create TOOLS directory: %w", err)
	}
	stage, err := os.MkdirTemp(dir, ".install-")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	names := slices.Sorted(maps.Keys(tools))
	client := newClient()
	for _, name := range names {
		t := tools[name]
		dest := filepath.Join(stage, name)
		reused, err := reuseExecutable(name, dest, t.executableDigest())
		if err != nil {
			return fmt.Errorf("tool %q: %w", name, err)
		}
		if reused {
			continue
		}
		if err := installTool(ctx, client, stage, name, t); err != nil {
			return fmt.Errorf("tool %q: %w", name, err)
		}
		if err := verifyExecutable(dest, t.executableDigest()); err != nil {
			return err
		}
	}
	if image != "" {
		dest := filepath.Join(stage, engineName)
		sha := os.Getenv("ENGINE_SHA256")
		if !sha256Pattern.MatchString(sha) {
			return errors.New("ENGINE_SHA256 must identify the render engine binary")
		}
		engine := os.Getenv("CROSSPLANE_ENGINE")
		if engine == "" {
			engine = "crossplane-engine"
		}
		reused, err := reuseExecutable(engine, dest, sha)
		if err != nil {
			return fmt.Errorf("engine: %w", err)
		}
		if !reused {
			if err := copyEngine(ctx, runDocker, image, dest); err != nil {
				return fmt.Errorf("engine: %w", err)
			}
			if err := verifyExecutable(dest, sha); err != nil {
				return err
			}
		}
		names = append(names, engineName)
	}
	return publish(stage, dir, names)
}

// Stage a copy so a later PATH change cannot swap out the verified executable.
func reuseExecutable(name, dest, expected string) (bool, error) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "self-hosted" || name == "" {
		return false, nil
	}
	path, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(path) {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return false, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return false, nil
	}
	sum, _, err := save(dest, file)
	if err = errors.Join(err, file.Close()); err != nil {
		return false, err
	}
	if sum != expected {
		fmt.Printf("Ignoring %s with a different checksum\n", filepath.Base(dest))
		return false, os.Remove(dest)
	}
	fmt.Printf("Reusing verified %s\n", filepath.Base(dest))
	return true, os.Chmod(dest, 0o755)
}

func verifyExecutable(path, expected string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("%s executable checksum mismatch", filepath.Base(path))
	}
	return nil
}

func publish(stage, dir string, names []string) error {
	for _, name := range names {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("publish %q: %w", name, err)
		}
	}
	return nil
}

func newClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The checksum covers the bytes as served, so never decompress transparently.
	transport.DisableCompression = true
	return &http.Client{
		Transport:     transport,
		Timeout:       downloadTimeout,
		CheckRedirect: checkRedirect,
	}
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: more than %d redirects", errRedirect, maxRedirects)
	}
	if err := requireHTTPS(req.URL); err != nil {
		return fmt.Errorf("%w: %w", errRedirect, err)
	}
	return nil
}

func installTool(ctx context.Context, client *http.Client, stage, name string, t tool) error {
	// Tool names cannot start with a dot, so this never collides with one.
	download := filepath.Join(stage, ".download")
	if err := fetchWithRetry(ctx, client, t, download); err != nil {
		return err
	}
	file, err := os.Open(download)
	if err != nil {
		return fmt.Errorf("open download: %w", err)
	}
	defer func() { _ = file.Close() }()

	dest := filepath.Join(stage, name)
	if isTarGz(t.URL) {
		return extract(file, name, dest)
	}
	return writeExecutable(dest, file)
}

func isTarGz(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && (strings.HasSuffix(u.Path, ".tar.gz") || strings.HasSuffix(u.Path, ".tgz"))
}

func fetchWithRetry(ctx context.Context, client *http.Client, t tool, dest string) error {
	for attempt := 1; ; attempt++ {
		retry, err := fetch(ctx, client, t, dest)
		if err == nil {
			return nil
		}
		if !retry || attempt == maxAttempts {
			return fmt.Errorf("download failed on attempt %d: %w", attempt, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("download cancelled: %w", ctx.Err())
		case <-time.After(retryDelay << (attempt - 1)):
		}
	}
}

// fetch downloads and verifies t once, reporting whether a failure is worth retrying.
func fetch(ctx context.Context, client *http.Client, t tool, dest string) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return isTransient(ctx, err), err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return isTransientStatus(resp.StatusCode), fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	sum, size, err := save(dest, resp.Body)
	if err != nil {
		return ctx.Err() == nil, fmt.Errorf("save response: %w", err)
	}
	if size > maxFileSize {
		return false, fmt.Errorf("download exceeds %d bytes", maxFileSize)
	}
	if sum != t.SHA256 {
		return false, fmt.Errorf("sha256 mismatch: want %s, got %s", t.SHA256, sum)
	}
	return false, nil
}

func isTransient(ctx context.Context, err error) bool {
	var certErr *tls.CertificateVerificationError
	return ctx.Err() == nil && !errors.Is(err, errRedirect) && !errors.As(err, &certErr)
}

func isTransientStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500
}

func save(dest string, r io.Reader) (sum string, size int64, err error) {
	file, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	size, err = io.Copy(io.MultiWriter(file, hash), io.LimitReader(r, maxFileSize+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

// extract writes the single regular file whose base name is exactly name.
// Archive paths never influence the destination.
func extract(archive io.Reader, name, dest string) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	found := false
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if header.Typeflag != tar.TypeReg || path.Base(header.Name) != name {
			continue
		}
		if !filepath.IsLocal(header.Name) {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		if found {
			return fmt.Errorf("archive contains more than one regular file named %q", name)
		}
		if err := writeExecutable(dest, reader); err != nil {
			return fmt.Errorf("extract %q: %w", header.Name, err)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("archive contains no regular file named %q", name)
	}
	return nil
}

func writeExecutable(dest string, r io.Reader) error {
	file, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	size, err := io.Copy(file, io.LimitReader(r, maxFileSize+1))
	// Chmod explicitly because the umask may have cleared bits at creation.
	if err := errors.Join(err, file.Chmod(0o755), file.Close()); err != nil {
		return err
	}
	if size == 0 {
		return errors.New("file is empty")
	}
	if size > maxFileSize {
		return fmt.Errorf("file exceeds %d bytes", maxFileSize)
	}
	return nil
}

// copyEngine copies the binary out of a container that is created but never started.
func copyEngine(ctx context.Context, docker dockerFunc, image, dest string) (err error) {
	// A chosen name allows cleanup even if create is interrupted before replying.
	container := "crossplane-engine-" + rand.Text()
	created := false
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		rmErr := docker(cleanup, "rm", "--force", "--volumes", container)
		if created {
			err = errors.Join(err, rmErr)
		}
	}()

	if err := docker(ctx, "create", "--platform", "linux/amd64", "--name", container, image); err != nil {
		return err
	}
	created = true
	if err := docker(ctx, "cp", "-L", container+":/bin/crossplane", dest); err != nil {
		return err
	}
	return makeExecutable(dest)
}

func makeExecutable(file string) error {
	info, err := os.Lstat(file)
	if err != nil {
		return fmt.Errorf("inspect copied binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("copied binary is not a non-empty regular file")
	}
	return os.Chmod(file, 0o755)
}

func runDocker(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker %s: %w", args[0], err)
	}
	return nil
}

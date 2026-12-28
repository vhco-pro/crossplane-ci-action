package ci

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	flociAttempts = 60
	flociInterval = 500 * time.Millisecond
)

type flociProfile struct {
	image string
	port  string
}

var flociProfiles = map[string]flociProfile{
	"floci":     {"docker.io/floci/floci@sha256:a1e100040c3930a17ac3cf475a26688bd9c11b87ddfed37a3064259312338687", "4566"},
	"floci-az":  {"docker.io/floci/floci-az@sha256:8e1a114d6c322691e48880dfb8f52b42b62808d86366b962621f948b0aa637f3", "4577"},  // 0.20.0
	"floci-gcp": {"docker.io/floci/floci-gcp@sha256:0c739d6decbd18119713e3945c313a1b5bb409ff8aa872a5c11162912e63a921", "4588"}, // 0.16.0
	"floci-oci": {"docker.io/floci/floci-oci@sha256:b5b27a712c5fdf153d19fb09bad98919939f834371afb45d0e90d751881ebf6f", "4599"}, // 0.9.1
}

// withFloci runs test against a disposable Floci container on the existing
// Docker daemon. The container is removed when test returns or ctx is cancelled.
func withFloci(ctx context.Context, profile flociProfile, test func(endpoint string) error) (err error) {
	// A unique name identifies the container even if docker run is interrupted
	// before it reports an ID.
	name := "floci-ci-" + rand.Text()
	remove := sync.OnceValue(func() error { return removeFloci(ctx, name) })
	defer func() { err = errors.Join(err, remove()) }()

	if _, err := docker(ctx, "run", "-d", "--name", name, "-p", "127.0.0.1::"+profile.port, profile.image); err != nil {
		return err
	}
	// Remove on cancellation too, since test does not receive ctx.
	stop := context.AfterFunc(ctx, func() { _ = remove() })
	defer stop()

	out, err := docker(ctx, "port", name, profile.port+"/tcp")
	if err != nil {
		return err
	}
	endpoint, err := flociEndpoint(out)
	if err != nil {
		return err
	}
	if err := waitForFloci(ctx, endpoint, flociAttempts, flociInterval); err != nil {
		return err
	}
	return errors.Join(test(endpoint), ctx.Err())
}

// docker returns the command's stdout. Errors omit command output, which may
// contain sensitive data.
func docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("docker %s: %w", args[0], err)
	}
	return string(out), nil
}

func removeFloci(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := docker(ctx, "rm", "-f", "-v", name)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok &&
		strings.Contains(strings.ToLower(string(exit.Stderr)), "no such container") {
		return nil // docker run failed before creating it
	}
	return err
}

// flociEndpoint converts docker port output to a URL, requiring exactly one
// loopback binding.
func flociEndpoint(out string) (string, error) {
	addr, err := netip.ParseAddrPort(strings.TrimSpace(out))
	if err != nil {
		return "", fmt.Errorf("parse floci port: %w", err)
	}
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return "", fmt.Errorf("unsafe floci address %s", addr)
	}
	return "http://" + addr.String(), nil
}

func waitForFloci(ctx context.Context, endpoint string, attempts int, interval time.Duration) error {
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       2 * time.Second,
	}
	var last error
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for floci: %w", err)
		}
		if last = checkFloci(ctx, client, endpoint); last == nil {
			return nil
		}
	}
	return fmt.Errorf("floci not ready after %d attempts: %w", attempts, last)
}

func checkFloci(ctx context.Context, client *http.Client, endpoint string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/_floci/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d", resp.StatusCode)
	}
	return nil
}

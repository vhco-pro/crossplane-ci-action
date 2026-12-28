// Package ci validates, scans, documents and bundles Crossplane APIs.
package ci

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Config holds the action inputs and the runner environment.
type Config struct {
	Source     string // workspace-relative source directory
	InputKind  string // auto, helm, manifests or kustomize
	Suite      string // optional source-relative test directory
	Workspace  string
	RunnerTemp string
	OutputFile string
	Crossplane string // crossplane binary; looked up on PATH when empty
	Engine     string // optional render engine, distinct from the CLI
	Emulator   string // optional service emulator for the suite

	Stdout, Stderr io.Writer
	HTTPClient     *http.Client
}

// FromEnv reads the configuration from the process environment.
func FromEnv() Config {
	return Config{
		Source:     os.Getenv("SOURCE"),
		InputKind:  os.Getenv("INPUT_KIND"),
		Suite:      os.Getenv("SUITE"),
		Workspace:  os.Getenv("GITHUB_WORKSPACE"),
		RunnerTemp: os.Getenv("RUNNER_TEMP"),
		OutputFile: os.Getenv("GITHUB_OUTPUT"),
		Crossplane: os.Getenv("CROSSPLANE_CLI"),
		Engine:     os.Getenv("CROSSPLANE_BINARY"),
		Emulator:   os.Getenv("EMULATOR"),
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		HTTPClient: &http.Client{Timeout: 2 * time.Minute},
	}
}

type pipeline struct {
	Config
	source string
	suite  string // empty unless explicitly configured
	kind   string
	work   string // removed when the run ends
	docs   string

	manifests string // directory holding only the rendered stream
	rendered  string
	functions string // empty when the stream has no Function
}

// Run executes the pipeline. Outputs are published only if every step succeeds.
func Run(ctx context.Context, cfg Config) (err error) {
	p := &pipeline{Config: cfg}
	if err := p.resolve(); err != nil {
		return err
	}
	if p.work, err = os.MkdirTemp(p.RunnerTemp, "crossplane-ci-work-"); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(p.work)) }()
	bundle, err := os.MkdirTemp(p.RunnerTemp, "crossplane-ci-bundle-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(bundle))
		}
	}()
	p.docs = filepath.Join(bundle, "docs")
	p.manifests = filepath.Join(p.work, "manifests")
	for _, dir := range []string{p.docs, p.manifests} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			return err
		}
	}

	objects, err := p.load(ctx)
	if err != nil {
		return err
	}
	stream, err := encode(objects)
	if err != nil {
		return err
	}
	p.rendered = filepath.Join(p.manifests, "install.yaml")
	if err := os.WriteFile(p.rendered, stream, 0o644); err != nil {
		return err
	}

	requests, err := p.validate(ctx, objects)
	if err != nil {
		return err
	}
	if err := p.scan(ctx); err != nil {
		return err
	}
	if err := p.generateDocs(ctx); err != nil {
		return err
	}
	if p.suite != "" {
		err = p.runSuite(ctx, requests, objects)
	} else {
		err = p.renderExamples(ctx, requests, objects, "", "")
	}
	if err != nil {
		return err
	}
	// The suite can write to the docs directory, so check it again.
	if err := p.checkDocs(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(bundle, "install.yaml"), stream, 0o644); err != nil {
		return err
	}
	return writeOutputs(p.OutputFile, [][2]string{
		{"docs", p.docs}, {"bundle", bundle}, {"kind", p.kind},
	})
}

func (p *pipeline) resolve() error {
	for _, v := range [][2]string{
		{"GITHUB_WORKSPACE", p.Workspace}, {"RUNNER_TEMP", p.RunnerTemp},
		{"GITHUB_OUTPUT", p.OutputFile}, {"SOURCE", p.Source},
	} {
		if v[1] == "" {
			return fmt.Errorf("%s is required", v[0])
		}
	}
	var err error
	if p.Workspace, err = realDir(p.Workspace); err != nil {
		return fmt.Errorf("GITHUB_WORKSPACE: %w", err)
	}
	if p.RunnerTemp, err = realDir(p.RunnerTemp); err != nil {
		return fmt.Errorf("RUNNER_TEMP: %w", err)
	}
	if p.source, err = safeDir(p.Workspace, p.Source); err != nil {
		return fmt.Errorf("SOURCE: %w", err)
	}
	if p.Emulator != "" {
		if _, ok := flociProfiles[p.Emulator]; !ok || p.Suite == "" {
			return errors.New("EMULATOR must be empty or one of floci, floci-az, floci-gcp and floci-oci with a suite")
		}
	}
	if p.Suite != "" {
		if p.suite, err = safeDir(p.source, p.Suite); err != nil {
			return fmt.Errorf("SUITE: %w", err)
		}
	}
	if p.kind, err = detectKind(p.source, cmp.Or(p.InputKind, "auto")); err != nil {
		return err
	}
	// Commands run in a scratch directory, so a relative binary must be made absolute.
	if p.Crossplane, err = exec.LookPath(cmp.Or(p.Crossplane, "crossplane")); err != nil {
		return err
	}
	p.Crossplane, err = filepath.Abs(p.Crossplane)
	return err
}

// validate checks the deployment stream and example requests against their schemas.
func (p *pipeline) validate(ctx context.Context, objects []object) ([]request, error) {
	extensions := "-"
	if functions := ofKind(objects, kindFunction); len(functions) > 0 {
		p.functions = filepath.Join(p.work, "functions.yaml")
		if err := writeObjects(p.functions, functions...); err != nil {
			return nil, err
		}
		extensions = p.functions
	}
	if err := p.validateResources(ctx, extensions, p.rendered); err != nil {
		return nil, err
	}

	requests, err := findRequests(p.source)
	if err != nil || len(requests) == 0 {
		return nil, err
	}
	xrds := filepath.Join(p.work, "xrds.yaml")
	if err := writeObjects(xrds, ofKind(objects, kindXRD)...); err != nil {
		return nil, err
	}
	for _, r := range requests {
		if err := p.validateResources(ctx, xrds, r.path); err != nil {
			return nil, err
		}
	}
	return requests, nil
}

func (p *pipeline) validateResources(ctx context.Context, extensions, resources string) error {
	return p.run(ctx, p.Crossplane, "resource", "validate", extensions, resources,
		"--error-on-missing-schemas", "--cache-dir", filepath.Join(p.work, "cache"))
}

func (p *pipeline) scan(ctx context.Context) error {
	for _, args := range [][]string{
		{"fs", "--scanners", "secret"},
		{"config", "--misconfig-scanners", "kubernetes"},
	} {
		target := p.manifests
		if args[0] == "fs" {
			target = p.source
		}
		args = append(args, "--exit-code", "1", "--skip-check-update",
			"--skip-version-check", "--disable-telemetry", target)
		if err := p.run(ctx, "trivy", args...); err != nil {
			return err
		}
	}
	return nil
}

var docFormats = []struct{ format, file string }{
	{"html", "index.html"},
	{"markdown", "README.md"},
}

func (p *pipeline) generateDocs(ctx context.Context) error {
	config := filepath.Join(cmp.Or(p.suite, filepath.Join(p.source, "tests")), "docs", "config.yml")
	hasConfig, err := isFile(config)
	if err != nil {
		return err
	}
	for _, d := range docFormats {
		args := []string{"generate", p.manifests, "--all-versions",
			"--format", d.format, "--output", filepath.Join(p.docs, d.file)}
		if d.format == "html" && hasConfig {
			args = append(args, "--config", config)
		}
		if err := p.run(ctx, "crossplane-docs", args...); err != nil {
			return err
		}
	}
	return p.checkDocs()
}

func (p *pipeline) checkDocs() error {
	for _, d := range docFormats {
		path := filepath.Join(p.docs, d.file)
		if ok, err := isFile(path); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("documentation %s was not generated", d.file)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("documentation %s is empty", d.file)
		}
	}
	return nil
}

func (p *pipeline) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	// A scratch directory keeps tools from loading configuration out of the repository.
	// Stdin stays nil, so commands reading "-" see an immediate EOF.
	cmd.Dir = p.work
	cmd.Stdout = p.Stdout
	cmd.Stderr = p.Stderr
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

func (p *pipeline) run(ctx context.Context, name string, args ...string) error {
	return p.start(p.command(ctx, name, args...))
}

func (p *pipeline) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	cmd := p.command(ctx, name, args...)
	cmd.Stdout = &out
	if err := p.start(cmd); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(out.Bytes())) == 0 {
		return nil, fmt.Errorf("%s: empty output", describe(cmd))
	}
	return out.Bytes(), nil
}

func (p *pipeline) start(cmd *exec.Cmd) error {
	p.logf("+ %s", strings.Join(cmd.Args, " "))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", describe(cmd), err)
	}
	return nil
}

func describe(cmd *exec.Cmd) string {
	return strings.Join(append([]string{filepath.Base(cmd.Args[0])}, cmd.Args[1:min(3, len(cmd.Args))]...), " ")
}

func (p *pipeline) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(p.Stderr, format+"\n", args...)
}

func writeOutputs(path string, outputs [][2]string) (err error) {
	var b strings.Builder
	for _, kv := range outputs {
		if strings.ContainsAny(kv[1], "\r\n") {
			return fmt.Errorf("output %s contains a line break", kv[0])
		}
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	_, err = f.WriteString(b.String())
	return err
}

package ci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const maxSchemaSize = 32 << 20

// suiteEnv lists the variables a suite may inherit. Tokens and runner files stay out.
var suiteEnv = []string{
	"PATH", "HOME", "LANG", "LC_ALL", "DOCKER_HOST", "SSL_CERT_FILE", "SSL_CERT_DIR",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// request is an examples/<name>/request.yaml file.
type request struct {
	object
	path string
}

func findRequests(source string) ([]request, error) {
	examples := filepath.Join(source, "examples")
	entries, err := os.ReadDir(examples)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var requests []request
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(examples, entry.Name(), "request.yaml")
		if ok, err := isFile(path); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		objects, err := parseFile(path)
		if err != nil {
			return nil, err
		}
		if len(objects) != 1 {
			return nil, fmt.Errorf("%s must contain exactly one resource", path)
		}
		requests = append(requests, request{object: objects[0], path: path})
	}
	return requests, nil
}

func (p *pipeline) renderExamples(ctx context.Context, requests []request, objects []object, outputDir, schemas string) error {
	if ok, err := isFile(filepath.Join(p.source, "tests", "ci.py")); err != nil {
		return err
	} else if ok {
		p.logf("tests/ci.py found but not run; set SUITE to enable it")
	}
	if len(requests) == 0 {
		return nil
	}
	if p.functions == "" {
		p.logf("skipping example renders: the source contains no Function")
		return nil
	}
	for _, r := range requests {
		if isClaim(r.object, ofKind(objects, kindXRD)) {
			p.logf("skipping render of %s: claims cannot be rendered", r.path)
			continue
		}
		composition, err := selectComposition(r.object, ofKind(objects, kindComposition))
		if err != nil {
			return fmt.Errorf("%s: %w", r.path, err)
		}
		file := filepath.Join(p.work, "composition.yaml")
		if err := writeObjects(file, composition); err != nil {
			return err
		}
		args := []string{"composition", "render", r.path, file, p.functions}
		if p.Engine != "" {
			args = append(args, "--crossplane-binary", p.Engine)
		}
		for _, extra := range [][2]string{
			{"--observed-resources", "observed.yaml"},
			{"--required-resources", "environment.yaml"},
		} {
			path := filepath.Join(filepath.Dir(r.path), extra[1])
			if ok, err := isFile(path); err != nil {
				return err
			} else if ok {
				args = append(args, extra[0], path)
			}
		}
		out, err := p.output(ctx, p.Crossplane, args...)
		if err != nil {
			return fmt.Errorf("%s: %w", r.path, err)
		}
		if outputDir != "" {
			if err := p.writeExample(ctx, r, out, outputDir, schemas); err != nil {
				return fmt.Errorf("%s: %w", r.path, err)
			}
		}
		if _, err := p.Stdout.Write(out); err != nil {
			return err
		}
	}
	return nil
}

func (p *pipeline) writeExample(ctx context.Context, r request, out []byte, outputDir, schemas string) error {
	objects, err := parse(r.path, out)
	if err != nil {
		return err
	}
	resources := slices.DeleteFunc(objects, func(o object) bool {
		return o.group() == r.group() && o.kind() == r.kind()
	})
	if len(resources) == 0 {
		return errors.New("render produced no managed resources")
	}
	name := filepath.Base(filepath.Dir(r.path))
	file := filepath.Join(outputDir, name+".yaml")
	if err := writeObjects(file, resources...); err != nil {
		return err
	}
	if err := p.validateResources(ctx, schemas, file); err != nil {
		return err
	}
	data := make([]map[string]any, 0, len(resources))
	for _, resource := range resources {
		data = append(data, resource.data)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outputDir, name+".json"), encoded, 0o644)
}

func isClaim(r object, xrds []object) bool {
	return slices.ContainsFunc(xrds, func(xrd object) bool {
		return xrd.str("spec", "group") == r.group() && xrd.str("spec", "claimNames", "kind") == r.kind()
	})
}

func selectComposition(r object, compositions []object) (object, error) {
	ref := r.str("spec", "crossplane", "compositionRef", "name")
	if ref == "" {
		ref = r.str("spec", "compositionRef", "name")
	}
	var matches []object
	for _, c := range compositions {
		if c.str("spec", "compositeTypeRef", "apiVersion") == r.str("apiVersion") &&
			c.str("spec", "compositeTypeRef", "kind") == r.kind() &&
			(ref == "" || c.str("metadata", "name") == ref) {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 0:
		return object{}, fmt.Errorf("no Composition matches %s %s", r.str("apiVersion"), r.kind())
	case 1:
		return matches[0], nil
	}
	return object{}, errors.New("several Compositions match; set compositionRef.name")
}

// runSuite runs the chart's assertions with a minimal environment.
func (p *pipeline) runSuite(ctx context.Context, requests []request, objects []object) error {
	script := filepath.Join(p.suite, "ci.py")
	var args []string
	schemas := filepath.Join(p.work, "schemas")
	switch p.Emulator {
	case "":
	case "floci":
		script = filepath.Join(p.suite, "verify.py")
		args = []string{"--schemas", schemas, "--docs", p.docs}
	default:
		script = filepath.Join(p.suite, "emulator.py")
	}
	if ok, err := isFile(script); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("SUITE has no %s: %s", filepath.Base(script), p.suite)
	}
	env := []string{
		"CROSSPLANE_BINARY=" + p.Engine,
		"CROSSPLANE_CI_DOCS=" + p.docs,
		"PYTHONDONTWRITEBYTECODE=1",
		"TMPDIR=" + p.work,
	}
	for _, key := range suiteEnv {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}

	lock := filepath.Join(p.suite, "provider.lock.yaml")
	if ok, err := isFile(lock); err != nil {
		return err
	} else if ok {
		if err := downloadSchemas(ctx, p.HTTPClient, lock, schemas); err != nil {
			return fmt.Errorf("%s: %w", lock, err)
		}
		env = append(env, "CROSSPLANE_CI_SCHEMAS="+schemas)
	} else if p.Emulator != "" {
		return fmt.Errorf("%s requires provider.lock.yaml", p.Emulator)
	}

	python := func(name, dir string, args ...string) error {
		cmd := p.command(ctx, name, args...)
		cmd.Dir, cmd.Env = dir, env
		return p.start(cmd)
	}
	interpreter := "python3"
	requirements := filepath.Join(p.suite, "requirements.txt")
	if ok, err := isFile(requirements); err != nil {
		return err
	} else if ok {
		venv := filepath.Join(p.work, "venv")
		if err := python(interpreter, p.work, "-m", "venv", venv); err != nil {
			return err
		}
		interpreter = filepath.Join(venv, "bin", "python")
		if err := python(interpreter, p.suite, "-m", "pip", "install",
			"--disable-pip-version-check", "--no-input", "-r", requirements); err != nil {
			return err
		}
	}
	if p.Emulator != "" && p.Emulator != "floci" {
		return p.runCloudEmulator(ctx, requests, objects, schemas, func(outputDir, endpoint string) error {
			return python(interpreter, p.source, script, "--rendered", outputDir, "--endpoint", endpoint)
		})
	}
	if err := python(interpreter, p.source, append([]string{script}, args...)...); err != nil {
		return err
	}
	if p.Emulator == "" {
		return nil
	}
	test := filepath.Join(p.suite, "sqs_emulator.py")
	if ok, err := isFile(test); err != nil {
		return err
	} else if !ok {
		return errors.New("floci requires sqs_emulator.py")
	}
	return withFloci(ctx, flociProfiles[p.Emulator], func(endpoint string) error {
		return python(interpreter, p.source, test, "--schemas", schemas, "--endpoint", endpoint)
	})
}

func (p *pipeline) runCloudEmulator(ctx context.Context, requests []request, objects []object, schemaDir string, test func(string, string) error) error {
	outputDir := filepath.Join(p.work, "examples")
	if err := os.Mkdir(outputDir, 0o755); err != nil {
		return err
	}
	schemas, err := filepath.Glob(filepath.Join(schemaDir, "*.yaml"))
	if err != nil {
		return err
	}
	if err := p.renderExamples(ctx, requests, objects, outputDir, strings.Join(schemas, ",")); err != nil {
		return err
	}
	rendered, err := filepath.Glob(filepath.Join(outputDir, "*.json"))
	if err != nil {
		return err
	}
	if len(rendered) == 0 {
		return errors.New("an emulator suite requires a rendered example request")
	}
	return withFloci(ctx, flociProfiles[p.Emulator], func(endpoint string) error {
		return test(outputDir, endpoint)
	})
}

var (
	schemaName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sha256Hex  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// downloadSchemas fetches every file in the lock into dir, verifying each digest before writing.
func downloadSchemas(ctx context.Context, client *http.Client, lockFile, dir string) error {
	data, err := os.ReadFile(lockFile)
	if err != nil {
		return err
	}
	var lock struct {
		Base  string            `yaml:"base"`
		Files map[string]string `yaml:"files"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&lock); err != nil {
		return err
	}
	base, err := url.Parse(lock.Base)
	if err != nil {
		return err
	}
	if base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("base must be a plain https URL")
	}
	if len(lock.Files) == 0 {
		return errors.New("files is empty")
	}
	names := slices.Sorted(maps.Keys(lock.Files))
	for _, name := range names {
		if !schemaName.MatchString(name) {
			return fmt.Errorf("invalid file name %q", name)
		}
		if !sha256Hex.MatchString(lock.Files[name]) {
			return fmt.Errorf("%s: invalid sha256", name)
		}
	}

	secure := http.Client{}
	if client != nil {
		secure = *client
	}
	secure.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("redirect to a non-https URL")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range names {
		body, err := fetch(ctx, &secure, base.JoinPath(name).String())
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sum := sha256.Sum256(body)
		if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, lock.Files[name]) {
			return fmt.Errorf("%s: sha256 mismatch: got %s, want %s", name, got, lock.Files[name])
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSchemaSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > maxSchemaSize {
		return nil, fmt.Errorf("invalid size: must be 1 to %d bytes", maxSchemaSize)
	}
	return body, nil
}

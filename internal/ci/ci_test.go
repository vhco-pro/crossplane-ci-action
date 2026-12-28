package ci

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	xrdYAML = `apiVersion: apiextensions.crossplane.io/v2
kind: CompositeResourceDefinition
metadata:
  name: buckets.example.org
spec:
  group: example.org
  names:
    kind: Bucket
    plural: buckets
`
	compositionYAML = `apiVersion: apiextensions.crossplane.io/v1
kind: Composition
metadata:
  name: buckets
spec:
  compositeTypeRef:
    apiVersion: example.org/v1
    kind: Bucket
  mode: Pipeline
`
	functionYAML = `apiVersion: pkg.crossplane.io/v1
kind: Function
metadata:
  name: function-kcl
spec:
  package: example.org/function-kcl:v1
`
	requestYAML = `apiVersion: example.org/v1
kind: Bucket
metadata:
  name: demo
spec: {}
`
	apiYAML = xrdYAML + "---\n" + compositionYAML
)

// harness runs the pipeline against stub executables that log their arguments.
type harness struct {
	t         *testing.T
	root      string
	workspace string
	temp      string
	bin       string
	cfg       Config
}

func newHarness(t *testing.T, files map[string]string) *harness {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:         t,
		root:      root,
		workspace: filepath.Join(root, "ws"),
		temp:      filepath.Join(root, "tmp"),
		bin:       filepath.Join(root, "bin"),
	}
	for _, dir := range []string{h.workspace, h.temp, h.bin} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTree(t, h.workspace, files)
	writeTree(t, root, map[string]string{"rendered.yaml": apiYAML})

	h.stub("helm", `[ "$1" = lint ] || cat '`+root+`/rendered.yaml'`)
	h.stub("kubectl", `cat '`+root+`/rendered.yaml'`)
	h.stub("trivy", "")
	h.stub("crossplane", `if [ "$1" = composition ]; then echo 'kind: Rendered'; else cat; fi`)
	h.stub("crossplane-docs", `while [ "$1" != --output ]; do shift; done; echo docs > "$2"`)
	h.stub("go", `env > '`+root+`/env'`)
	t.Setenv("PATH", h.bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	h.cfg = Config{
		Source:     "api",
		Workspace:  h.workspace,
		RunnerTemp: h.temp,
		OutputFile: filepath.Join(root, "output"),
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}
	return h
}

func (h *harness) stub(name, body string) {
	h.t.Helper()
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"%s $*\" >> '%s/log'\n%s\n", name, h.root, body)
	if err := os.WriteFile(filepath.Join(h.bin, name), []byte(script), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// log returns the logged commands with random directories replaced by WORK and BUNDLE.
func (h *harness) log() []string {
	h.t.Helper()
	var lines []string
	for line := range strings.Lines(read(h.t, filepath.Join(h.root, "log"))) {
		fields := strings.Fields(line)
		for i, field := range fields {
			if rel, ok := strings.CutPrefix(field, h.temp+"/crossplane-ci-"); ok {
				dir, rest, _ := strings.Cut(rel, "/")
				dir, _, _ = strings.Cut(dir, "-")
				field = strings.ToUpper(dir) + "/" + rest
			}
			fields[i] = strings.TrimPrefix(field, h.workspace+"/")
		}
		lines = append(lines, strings.Join(fields, " "))
	}
	return lines
}

func (h *harness) outputs() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	for line := range strings.Lines(read(h.t, h.cfg.OutputFile)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		out[k] = v
	}
	return out
}

func (h *harness) assertNothingPublished() {
	h.t.Helper()
	if _, err := os.Stat(h.cfg.OutputFile); !os.IsNotExist(err) {
		h.t.Errorf("GITHUB_OUTPUT was written: %v", err)
	}
	if left, _ := os.ReadDir(h.temp); len(left) != 0 {
		h.t.Errorf("temporary files left behind: %v", left)
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got error %v, want it to contain %q", err, want)
	}
}

func TestRunManifests(t *testing.T) {
	h := newHarness(t, map[string]string{
		"api/xrd.yaml":                       xrdYAML,
		"api/nested/composition.yml":         compositionYAML,
		"api/functions.yaml":                 "# only a comment\n---\n" + functionYAML,
		"api/examples/full/request.yaml":     requestYAML,
		"api/examples/full/observed.yaml":    "kind: Observed\n",
		"api/examples/full/environment.yaml": "kind: Environment\n",
		"api/tests/docs/config.yml":          "title: demo\n",
		"api/tests/ignored.yaml":             "not: a manifest\n",
	})
	if err := Run(t.Context(), h.cfg); err != nil {
		t.Fatal(err)
	}

	const validate = " --error-on-missing-schemas --cache-dir WORK/cache"
	const trivy = " --exit-code 1 --skip-check-update --skip-version-check --disable-telemetry WORK/manifests"
	want := []string{
		"crossplane resource validate WORK/functions.yaml WORK/manifests/install.yaml" + validate,
		"crossplane resource validate WORK/xrds.yaml api/examples/full/request.yaml" + validate,
		"trivy fs --scanners secret" + strings.Replace(trivy, "WORK/manifests", "api", 1),
		"trivy config --misconfig-scanners kubernetes" + trivy,
		"crossplane-docs generate WORK/manifests --all-versions --format html --output BUNDLE/docs/index.html --config api/tests/docs/config.yml",
		"crossplane-docs generate WORK/manifests --all-versions --format markdown --output BUNDLE/docs/README.md",
		"crossplane composition render api/examples/full/request.yaml WORK/composition.yaml WORK/functions.yaml" +
			" --observed-resources api/examples/full/observed.yaml --required-resources api/examples/full/environment.yaml",
	}
	if got := h.log(); !slices.Equal(got, want) {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	out := h.outputs()
	if out["kind"] != "manifests" || out["docs"] != filepath.Join(out["bundle"], "docs") {
		t.Errorf("unexpected outputs %v", out)
	}
	objects, err := parseFile(filepath.Join(out["bundle"], "install.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDeployment(objects); err != nil || len(objects) != 3 {
		t.Errorf("bundle holds %d objects (%v), want a valid stream of 3", len(objects), err)
	}
	for _, name := range []string{"index.html", "README.md"} {
		if read(t, filepath.Join(out["docs"], name)) == "" {
			t.Errorf("%s is empty", name)
		}
	}
	if left, _ := os.ReadDir(h.temp); len(left) != 1 {
		t.Errorf("want only the bundle in RUNNER_TEMP, got %v", left)
	}
}

func TestRunHelmWithSuite(t *testing.T) {
	h := newHarness(t, map[string]string{
		"api/Chart.yaml":                 "name: api\n",
		"api/examples/demo/request.yaml": requestYAML,
		"api/suite/go.mod":               "module example.org/suite\n",
	})
	writeTree(t, h.root, map[string]string{"rendered.yaml": apiYAML + "---\n" + functionYAML})
	h.cfg.Suite = "suite"
	t.Setenv("GITHUB_TOKEN", "hunter2")
	if err := Run(t.Context(), h.cfg); err != nil {
		t.Fatal(err)
	}

	log := h.log()
	if log[0] != "helm lint api --strict" || !strings.HasPrefix(log[1], "helm template api api") {
		t.Errorf("unexpected helm commands %q", log[:2])
	}
	if last := log[len(log)-1]; last != "go test -mod=readonly -count=1 -timeout=10m -v ./..." {
		t.Errorf("last command = %q", last)
	}
	for _, line := range log {
		if strings.Contains(line, "composition render") {
			t.Errorf("suite owns render tests, but got %q", line)
		}
	}
	env := read(t, filepath.Join(h.root, "env"))
	for _, want := range []string{
		"CROSSPLANE_CI_DOCS=" + h.outputs()["docs"] + "\n",
		"CROSSPLANE_BINARY=\n",
		"CROSSPLANE_CI_SOURCE=" + filepath.Join(h.workspace, "api") + "\n",
		"GOWORK=off\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("suite environment lacks %q", want)
		}
	}
	for _, unwanted := range []string{"GITHUB_TOKEN", "CROSSPLANE_CI_SCHEMAS"} {
		if strings.Contains(env, unwanted) {
			t.Errorf("suite environment contains %s", unwanted)
		}
	}
}

func TestCloudEmulatorRequiresLockedProviderSchemas(t *testing.T) {
	for _, profile := range []string{"floci-az", "floci-gcp", "floci-oci"} {
		t.Run(profile, func(t *testing.T) {
			h := newHarness(t, map[string]string{
				"api/api.yaml":                   apiYAML + "---\n" + functionYAML,
				"api/examples/demo/request.yaml": requestYAML,
				"api/tests/go.mod":               "module example.org/suite\n",
			})
			h.cfg.Suite, h.cfg.Emulator = "tests", profile
			wantError(t, Run(t.Context(), h.cfg), "requires provider.lock.yaml")
			h.assertNothingPublished()
		})
	}
}

func TestRunKustomizeWithoutFunctions(t *testing.T) {
	h := newHarness(t, map[string]string{
		"api/kustomization.yaml":         "resources: [api.yaml]\n",
		"api/api.yaml":                   apiYAML,
		"api/examples/demo/request.yaml": requestYAML,
	})
	if err := Run(t.Context(), h.cfg); err != nil {
		t.Fatal(err)
	}
	log := h.log()
	if !strings.HasPrefix(log[0], "kubectl kustomize api ") ||
		!strings.HasPrefix(log[1], "crossplane resource validate - WORK/manifests/install.yaml") {
		t.Errorf("unexpected commands %q", log)
	}
	if h.outputs()["kind"] != "kustomize" {
		t.Errorf("unexpected outputs %v", h.outputs())
	}
}

func TestRunFailuresPublishNothing(t *testing.T) {
	tests := map[string]struct{ tool, body, want string }{
		"validation":    {"crossplane", "exit 1", "crossplane resource validate"},
		"scan finding":  {"trivy", `[ "$1" = fs ]`, "trivy config"},
		"empty docs":    {"crossplane-docs", `while [ "$1" != --output ]; do shift; done; : > "$2"`, "index.html is empty"},
		"missing docs":  {"crossplane-docs", "", "index.html was not generated"},
		"empty render":  {"crossplane", "", "empty output"},
		"render failed": {"crossplane", `[ "$1" = resource ]`, "crossplane composition render"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, map[string]string{
				"api/api.yaml":                   apiYAML + "---\n" + functionYAML,
				"api/examples/demo/request.yaml": requestYAML,
			})
			h.stub(tt.tool, tt.body)
			wantError(t, Run(t.Context(), h.cfg), tt.want)
			h.assertNothingPublished()
		})
	}
}

func TestSafeDir(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"ws/ok/a.yaml": "", "ws/inner/a.yaml": "", "ws/file": "", "outside/a.yaml": "",
	})
	ws := filepath.Join(root, "ws")
	for link, target := range map[string]string{"link": "../outside", "inner/b.yaml": "a.yaml"} {
		if err := os.Symlink(target, filepath.Join(ws, link)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := safeDir(ws, "ok"); err != nil || got != filepath.Join(ws, "ok") {
		t.Errorf("safeDir(ok) = %q, %v", got, err)
	}
	for _, rel := range []string{"../outside", "ok/../../outside", filepath.Join(ws, "ok"), "link", "inner", "file", "missing"} {
		if got, err := safeDir(ws, rel); err == nil {
			t.Errorf("safeDir(%q) = %q, want an error", rel, got)
		}
	}
}

func TestDetectKind(t *testing.T) {
	tests := []struct {
		files, requested, want, err string
	}{
		{"Chart.yaml", "auto", "helm", ""},
		{"kustomization.yaml", "auto", "kustomize", ""},
		{"kustomization.yml", "auto", "kustomize", ""},
		{"Kustomization", "auto", "kustomize", ""},
		{"xrd.yaml", "auto", "manifests", ""},
		{"Chart.yaml Kustomization", "auto", "", "set INPUT_KIND"},
		{"Chart.yaml Kustomization", "helm", "helm", ""},
		{"Chart.yaml Kustomization", "kustomize", "kustomize", ""},
		{"kustomization.yaml kustomization.yml", "kustomize", "", "multiple kustomization"},
		{"xrd.yaml", "helm", "", "no Chart.yaml"},
		{"xrd.yaml", "kustomize", "", "no kustomization"},
		{"xrd.yaml", "jsonnet", "", "INPUT_KIND"},
	}
	for _, tt := range tests {
		t.Run(tt.files+" "+tt.requested, func(t *testing.T) {
			dir := t.TempDir()
			for name := range strings.FieldsSeq(tt.files) {
				writeTree(t, dir, map[string]string{name: ""})
			}
			got, err := detectKind(dir, tt.requested)
			if tt.err != "" {
				wantError(t, err, tt.err)
			} else if err != nil || got != tt.want {
				t.Errorf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestCheckKustomization(t *testing.T) {
	tests := map[string]struct{ config, want string }{
		"local":            {"resources: [../base, extra.yaml]\npatches: [{path: patch.yaml}, {patch: '[]'}]", ""},
		"url":              {"resources: ['https://example.org/x.yaml']", "plain local path"},
		"git shorthand":    {"resources: [github.com/org/repo]", "plain local path"},
		"missing":          {"resources: [nope.yaml]", "no such file"},
		"escape":           {"resources: [../../outside.yaml]", "escapes"},
		"patch escape":     {"patches: [{path: ../../outside.yaml}]", "escapes"},
		"patch key case":   {"patches: [{Path: patch.yaml}]", "unsupported field"},
		"helm":             {"helmCharts: [{name: x}]", "unsupported field"},
		"field case":       {"HelmCharts: [{name: x}]", "unsupported field"},
		"generator":        {"generators: [extra.yaml]", "unsupported field"},
		"nested unsafe":    {"resources: [../unsafe]", "unsupported field"},
		"no kustomization": {"resources: [../empty]", "no kustomization"},
		"second document":  {"resources: []\n---\nhelmCharts: []", "exactly one"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "src")
			overlay := filepath.Join(src, "overlay")
			writeTree(t, dir, map[string]string{"outside.yaml": ""})
			writeTree(t, src, map[string]string{
				"base/kustomization.yaml":   "resources: [api.yaml]",
				"base/api.yaml":             "",
				"unsafe/kustomization.yaml": "transformers: [x.yaml]",
				"empty/file":                "",
			})
			writeTree(t, overlay, map[string]string{
				"kustomization.yaml": tt.config,
				"extra.yaml":         "",
				"patch.yaml":         "",
			})
			// A local directory must not legitimize a name kustomize would clone.
			writeTree(t, filepath.Join(overlay, "github.com/org/repo"), map[string]string{"kustomization.yaml": "resources: []"})

			err := checkKustomization(src, overlay, map[string]bool{})
			if tt.want != "" {
				wantError(t, err, tt.want)
			} else if err != nil {
				t.Error(err)
			}
		})
	}
}

func TestRejectUnsupportedManifests(t *testing.T) {
	tests := map[string]struct{ manifest, want string }{
		"other group":    {apiYAML + "---\napiVersion: v1\nkind: Secret\nmetadata: {name: x}\n", "unsupported manifest v1 Secret"},
		"no identity":    {apiYAML + "---\nfoo: bar\n", "metadata.name are required"},
		"not a mapping":  {"- a\n- b\n", "cannot unmarshal"},
		"duplicate":      {apiYAML + "---\n" + xrdYAML, "duplicate manifest"},
		"duplicate key":  {xrdYAML + "kind: Other\n", "already defined"},
		"no composition": {xrdYAML, "no Composition"},
		"no xrd":         {compositionYAML, "no CompositeResourceDefinition"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, map[string]string{"api/api.yaml": tt.manifest})
			wantError(t, Run(t.Context(), h.cfg), tt.want)
			h.assertNothingPublished()
		})
	}
}

func TestSelectComposition(t *testing.T) {
	other := strings.Replace(compositionYAML, "name: buckets", "name: other", 1)
	compositions, err := parse("compositions", []byte(compositionYAML+"---\n"+other))
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct{ spec, want, err string }{
		"ambiguous": {"{}", "", "several Compositions"},
		"v2 ref":    {"{crossplane: {compositionRef: {name: other}}}", "other", ""},
		"v1 ref":    {"{compositionRef: {name: buckets}}", "buckets", ""},
		"unknown":   {"{compositionRef: {name: nope}}", "", "no Composition"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r, err := parse("request", []byte(strings.Replace(requestYAML, "{}", tt.spec, 1)))
			if err != nil {
				t.Fatal(err)
			}
			got, err := selectComposition(r[0], compositions)
			if tt.err != "" {
				wantError(t, err, tt.err)
			} else if err != nil || got.str("metadata", "name") != tt.want {
				t.Errorf("got %q, %v; want %q", got.str("metadata", "name"), err, tt.want)
			}
		})
	}
}

func TestDownloadSchemas(t *testing.T) {
	const body = "kind: CustomResourceDefinition\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crds/bucket.yaml":
			_, _ = io.WriteString(w, body)
		case "/crds/downgrade.yaml":
			http.Redirect(w, r, "http://"+r.Host+"/crds/bucket.yaml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	base := server.URL + "/crds"

	tests := map[string]struct{ base, name, sum, want string }{
		"verified":     {base, "bucket.yaml", sum, ""},
		"mismatch":     {base, "bucket.yaml", strings.Repeat("0", 64), "sha256 mismatch"},
		"not found":    {base, "other.yaml", sum, "404"},
		"plain http":   {strings.Replace(base, "https", "http", 1), "bucket.yaml", sum, "https URL"},
		"downgrade":    {base, "downgrade.yaml", sum, "non-https"},
		"traversal":    {base, "../bucket.yaml", sum, "invalid file name"},
		"short digest": {base, "bucket.yaml", "abc", "invalid sha256"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeTree(t, dir, map[string]string{
				"lock.yaml": fmt.Sprintf("base: %s\nfiles:\n  %q: %q\n", tt.base, tt.name, tt.sum),
			})
			out := filepath.Join(dir, "schemas")
			err := downloadSchemas(t.Context(), server.Client(), filepath.Join(dir, "lock.yaml"), out)
			if tt.want != "" {
				wantError(t, err, tt.want)
				if left, _ := os.ReadDir(out); len(left) != 0 {
					t.Errorf("unverified files were written: %v", left)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := read(t, filepath.Join(out, tt.name)); got != body {
				t.Errorf("got %q", got)
			}
		})
	}
}

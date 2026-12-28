package ci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	kindXRD         = "CompositeResourceDefinition"
	kindComposition = "Composition"
	kindFunction    = "Function"
)

// supportedGroups are the API groups whose schemas ship with Crossplane. Anything
// else has no schema to validate against.
var supportedGroups = []string{
	"apiextensions.crossplane.io",
	"ops.crossplane.io",
	"pkg.crossplane.io",
	"protection.crossplane.io",
}

func realDir(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", path)
	}
	return path, nil
}

// safeDir resolves rel below root, rejecting escapes and any symlink or special
// file on the way to or inside the directory.
func safeDir(root, rel string) (string, error) {
	if !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%q must be a relative path inside the workspace", rel)
	}
	dir := root
	for part := range strings.SplitSeq(filepath.Clean(rel), string(filepath.Separator)) {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("%s is not a directory (symlinks are not allowed)", dir)
		}
	}
	return dir, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == ".git":
			return fs.SkipDir
		case !d.IsDir() && !d.Type().IsRegular():
			return fmt.Errorf("%s is a symlink or special file", path)
		}
		return nil
	})
}

// isFile reports whether path exists, failing if it is not a regular file.
func isFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	return true, nil
}

func detectKind(dir, requested string) (string, error) {
	if !slices.Contains([]string{"auto", "helm", "manifests", "kustomize"}, requested) {
		return "", fmt.Errorf("INPUT_KIND %q must be auto, helm, manifests or kustomize", requested)
	}
	if requested == "manifests" {
		return requested, nil
	}
	chart, err := isFile(filepath.Join(dir, "Chart.yaml"))
	if err != nil {
		return "", err
	}
	if requested == "helm" {
		if !chart {
			return "", fmt.Errorf("no Chart.yaml in %s", dir)
		}
		return requested, nil
	}
	kustomization, err := findKustomization(dir)
	if err != nil {
		return "", err
	}
	switch {
	case requested == "kustomize" && kustomization == "":
		return "", fmt.Errorf("no kustomization file in %s", dir)
	case requested == "kustomize":
		return requested, nil
	case chart && kustomization != "":
		return "", fmt.Errorf("%s has both a chart and a kustomization; set INPUT_KIND", dir)
	case chart:
		return "helm", nil
	case kustomization != "":
		return "kustomize", nil
	}
	return "manifests", nil
}

func findKustomization(dir string) (string, error) {
	found := ""
	for _, name := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization"} {
		path := filepath.Join(dir, name)
		ok, err := isFile(path)
		if err != nil {
			return "", err
		}
		if ok && found != "" {
			return "", fmt.Errorf("%s has multiple kustomization files", dir)
		}
		if ok {
			found = path
		}
	}
	return found, nil
}

// load renders the source and returns its verified deployment objects.
func (p *pipeline) load(ctx context.Context) ([]object, error) {
	var objects []object
	var err error
	if p.kind == "manifests" {
		objects, err = gather(p.source, p.suite)
	} else {
		var data []byte
		if data, err = p.render(ctx); err == nil {
			objects, err = parse("rendered "+p.kind+" output", data)
		}
	}
	if err != nil {
		return nil, err
	}
	return objects, checkDeployment(objects)
}

func (p *pipeline) render(ctx context.Context) ([]byte, error) {
	if p.kind == "helm" {
		if err := p.run(ctx, "helm", "lint", p.source, "--strict"); err != nil {
			return nil, err
		}
		metadata, err := os.ReadFile(filepath.Join(p.source, "Chart.yaml"))
		if err != nil {
			return nil, err
		}
		var chart struct {
			Name string `yaml:"name"`
		}
		if err := yaml.Unmarshal(metadata, &chart); err != nil {
			return nil, err
		}
		if chart.Name == "" {
			return nil, errors.New("chart name is required")
		}
		return p.output(ctx, "helm", "template", chart.Name, p.source, "--include-crds", "--skip-tests")
	}
	if err := checkKustomization(p.source, p.source, map[string]bool{}); err != nil {
		return nil, err
	}
	return p.output(ctx, "kubectl", "kustomize", p.source, "--load-restrictor", "LoadRestrictionsRootOnly")
}

// gather reads every manifest below dir, skipping hidden, examples, tests and suite directories.
func gather(dir, suite string) ([]object, error) {
	var objects []object
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != dir && (name == "examples" || name == "tests" || path == suite || strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		if path == filepath.Join(dir, "crossplane.yaml") {
			metadata, err := parseFile(path)
			if err != nil {
				return err
			}
			if len(metadata) == 1 && metadata[0].group() == "meta.pkg.crossplane.io" && metadata[0].kind() == "Configuration" {
				return nil
			}
		}
		if ext := filepath.Ext(name); ext != ".yaml" && ext != ".yml" {
			return nil
		}
		parsed, err := parseFile(path)
		objects = append(objects, parsed...)
		return err
	})
	return objects, err
}

// Only these fields are accepted. Generators, transformers, Helm and OpenAPI
// fields can read other files, run plugins or reach the network. Kustomize matches
// keys case-insensitively, so unknown spellings must be rejected as well.
var kustomizeFields = []string{
	"apiVersion", "kind", "metadata", "resources", "components", "patches", "replacements",
	"namespace", "namePrefix", "nameSuffix", "labels", "commonLabels", "commonAnnotations",
	"images", "replicas", "buildMetadata", "sortOptions",
}

var kustomizeItemFields = map[string][]string{
	"patches":      {"path", "patch", "target", "options"},
	"replacements": {"path", "source", "targets"},
}

func checkKustomization(root, dir string, seen map[string]bool) error {
	if seen[dir] {
		return nil
	}
	seen[dir] = true
	file, err := findKustomization(dir)
	if err != nil {
		return err
	}
	if file == "" {
		return fmt.Errorf("no kustomization file in %s", dir)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var config map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&config); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return fmt.Errorf("%s must contain exactly one YAML document", file)
	}
	for field := range config {
		if !slices.Contains(kustomizeFields, field) {
			return fmt.Errorf("%s: unsupported field %q", file, field)
		}
	}

	for _, field := range []string{"resources", "components"} {
		items, err := list(config, field)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, item := range items {
			target, isDir, err := localPath(root, dir, item)
			if err != nil {
				return fmt.Errorf("%s: %s: %w", file, field, err)
			}
			if isDir {
				if err := checkKustomization(root, target, seen); err != nil {
					return err
				}
			}
		}
	}
	for field, allowed := range kustomizeItemFields {
		items, err := list(config, field)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: %s entries must be mappings", file, field)
			}
			for key := range entry {
				if !slices.Contains(allowed, key) {
					return fmt.Errorf("%s: unsupported field %q in %s", file, key, field)
				}
			}
			if path, ok := entry["path"]; ok {
				if _, isDir, err := localPath(root, dir, path); err != nil {
					return fmt.Errorf("%s: %s: %w", file, field, err)
				} else if isDir {
					return fmt.Errorf("%s: %s: %v is a directory", file, field, path)
				}
			}
		}
	}
	return nil
}

func list(config map[string]any, field string) ([]any, error) {
	if config[field] == nil {
		return nil, nil
	}
	items, ok := config[field].([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a list", field)
	}
	return items, nil
}

// localPath resolves a kustomize path that must exist inside root. Kustomize
// tries to parse directories as Git remotes before looking on disk, so remote-looking
// names are rejected even when a matching local path exists.
func localPath(root, dir string, value any) (path string, isDir bool, err error) {
	name, ok := value.(string)
	if !ok || name == "" {
		return "", false, fmt.Errorf("invalid path %v", value)
	}
	lower := strings.ToLower(name)
	remote := strings.ContainsAny(name, `:?@%\`)
	for _, marker := range []string{"//", "github.com", ".git", "_git"} {
		remote = remote || strings.Contains(lower, marker)
	}
	if remote || filepath.IsAbs(name) {
		return "", false, fmt.Errorf("%q is not a plain local path", name)
	}
	path = filepath.Join(dir, name)
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", false, fmt.Errorf("%q escapes the source directory", name)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", false, err
	}
	return path, info.IsDir(), nil
}

// object is one Kubernetes resource. It keeps the YAML node so that writing it
// back preserves its content.
type object struct {
	node *yaml.Node
	data map[string]any
}

// str returns the string at the given path, or "" if there is none.
func (o object) str(path ...string) string {
	var value any = o.data
	for _, key := range path {
		m, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		value = m[key]
	}
	s, _ := value.(string)
	return s
}

func (o object) kind() string { return o.str("kind") }

// group returns the API group, or "" for the core group.
func (o object) group() string {
	group, _, ok := strings.Cut(o.str("apiVersion"), "/")
	if !ok {
		return ""
	}
	return group
}

func parseFile(path string) ([]object, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parse(path, data)
}

func parse(label string, data []byte) ([]object, error) {
	var objects []object
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		node := new(yaml.Node)
		if err := dec.Decode(node); err == io.EOF {
			return objects, nil
		} else if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
			continue
		}
		o := object{node: node}
		if err := node.Decode(&o.data); err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if o.str("apiVersion") == "" || o.kind() == "" || o.str("metadata", "name") == "" {
			return nil, fmt.Errorf("%s:%d: unsupported manifest: apiVersion, kind and metadata.name are required",
				label, node.Content[0].Line)
		}
		objects = append(objects, o)
	}
}

func checkDeployment(objects []object) error {
	seen := map[string]bool{}
	for _, o := range objects {
		if !slices.Contains(supportedGroups, o.group()) {
			return fmt.Errorf("unsupported manifest %s %s %q", o.str("apiVersion"), o.kind(), o.str("metadata", "name"))
		}
		id := strings.Join([]string{o.group(), o.kind(), o.str("metadata", "namespace"), o.str("metadata", "name")}, "/")
		if seen[id] {
			return fmt.Errorf("duplicate manifest %s", id)
		}
		seen[id] = true
	}
	for _, kind := range []string{kindXRD, kindComposition} {
		if len(ofKind(objects, kind)) == 0 {
			return fmt.Errorf("source contains no %s", kind)
		}
	}
	return nil
}

func ofKind(objects []object, kind string) []object {
	group := "apiextensions.crossplane.io"
	if kind == kindFunction {
		group = "pkg.crossplane.io"
	}
	var out []object
	for _, o := range objects {
		if o.group() == group && o.kind() == kind {
			out = append(out, o)
		}
	}
	return out
}

func encode(objects []object) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	for _, o := range objects {
		if err := enc.Encode(o.node); err != nil {
			return nil, err
		}
	}
	err := enc.Close()
	return b.Bytes(), err
}

func writeObjects(path string, objects ...object) error {
	data, err := encode(objects)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

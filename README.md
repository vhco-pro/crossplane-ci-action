# Crossplane CI

Validate a Helm chart, a Kustomize overlay or a directory of Crossplane YAML with one [composite action](action.yml). The action produces a checked `install.yaml` and documentation in one bundle.

## Architecture

![The CI action reads the source, checks the rendered resources, then puts the manifests and documentation in one bundle.](docs/architecture/architecture.svg)

[Editable draw.io diagram](docs/architecture/architecture.drawio) · [Source references](docs/architecture/brief.md)

## Inputs

- `source` selects a directory relative to the checkout. The default `input-kind` is `auto`. Set it to `helm`, `kustomize` or `manifests` to choose explicitly.
- `suite` selects a Go module relative to the source. CI runs `go test` in that directory with a read-only module graph.
- `emulator` selects `floci` for AWS, `floci-az` for Azure, `floci-gcp` for Google Cloud or `floci-oci` for Oracle Cloud. An emulator suite needs a `provider.lock.yaml` and at least one `examples/<name>/request.yaml`.

For every emulator profile, the Crossplane CLI renders each example and validates its managed resources against the locked provider schemas. CI starts and removes the loopback container. Go tests read the endpoint from `CROSSPLANE_CI_EMULATOR_URL` and find an array of managed resources per example in `CROSSPLANE_CI_EXAMPLES/<name>.json`. This exercises service APIs without a cloud account.

Suites can also read `CROSSPLANE_CI_SOURCE`, `CROSSPLANE_CI_INSTALL`, `CROSSPLANE_CI_DOCS`, `CROSSPLANE_CLI` and `CROSSPLANE_BINARY`. When a lock is present, `CROSSPLANE_CI_SCHEMAS` points to the verified CRDs.

## Checks and outputs

The [runner](internal/ci/ci.go) validates the rendered stream and example requests, scans for secrets and Kubernetes misconfigurations, and generates HTML and Markdown with crossplane-docs. Include the Crossplane Function definitions so the validator can load pipeline input schemas. Use local Kustomize resources within the source directory.

On success, `kind` identifies the source type, `docs` points to the generated pages, and `bundle` contains both the deployment stream and those pages. Use a Linux x64 runner with Docker for rendering. The action [installs its tools](cmd/install/tools.yaml) with pinned checksums.

See the [shared workflow](https://github.com/vhco-pro/crossplane-release-workflow/tree/feat/crossplane-toolkit) for the consumer example.

## Runner setup

The action builds two Go executables. [The runner](cmd/crossplane-ci/main.go) reads action inputs from the environment. [The installer](cmd/install/main.go) prepares the pinned tools. Both have a single operation, so the standard library handles the entry points.

On self-hosted Linux x64 runners, put `kubectl`, `crossplane-docs` and `trivy` on PATH. Put the render engine on PATH as `crossplane-engine` or set `CROSSPLANE_ENGINE` to its absolute path. The installer copies an executable into the job directory and reuses it only when its SHA-256 matches the pin. A missing or mismatched executable triggers the normal verified download or engine extraction. GitHub-hosted runners use the pinned setup path. Helm, the Crossplane CLI and Go use their own setup actions.

[Build and setup measurements](docs/runner-performance.md)

## Local verification

Run `./scripts/check` with Go 1.27.5, golangci-lint 2.14.0, govulncheck 1.8.0 and Gitleaks 8.21.2. The [tests](internal/ci/ci_test.go) cover source detection, validation failures and suite isolation. The [installer tests](cmd/install/main_test.go) exercise checksums, redirects and cleanup.

# Crossplane CI

Validate a Helm chart, a Kustomize overlay or a directory of Crossplane YAML with one [composite action](action.yml). The action produces a checked `install.yaml` and documentation in one bundle.

## Architecture

![The CI action reads the source, checks the rendered resources, then puts the manifests and documentation in one bundle.](docs/architecture/architecture.svg)

[Editable draw.io diagram](docs/architecture/architecture.drawio) · [Source references](docs/architecture/brief.md)

## Inputs

- `source` selects a directory relative to the checkout. The default `input-kind` is `auto`. Set it to `helm`, `kustomize` or `manifests` to choose explicitly.
- `suite` selects a test directory relative to the source. A custom suite uses `ci.py`, with optional `requirements.txt` and `provider.lock.yaml`.
- `emulator: floci` runs the SQS scenario with `verify.py`, `sqs_emulator.py` and a provider schema lock. The action starts and removes its own loopback container.
- `emulator: floci-az`, `floci-gcp` or `floci-oci` runs the suite's `emulator.py` against the pinned Azure, Google Cloud or Oracle Cloud emulator. The suite needs a `provider.lock.yaml` and at least one `examples/<name>/request.yaml`.

For those three profiles, the Crossplane CLI renders each example and validates its managed resources against the locked provider schemas. The action calls `emulator.py --rendered <directory> --endpoint <url>` with one JSON array of managed resources per example. The suite uses those resources to exercise the loopback API. CI starts and removes the emulator container. The API test does not run provider controllers or connect to a cloud account.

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

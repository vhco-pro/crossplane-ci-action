# Crossplane CI

The diagram shows the path through the review branch.

| ID | Label | Parent ID | Status | Evidence |
| --- | --- | --- | --- | --- |
| source | Source directory | 1 | documented | `internal/ci/source.go:96-131` |
| render | Deployment stream | 1 | documented | `internal/ci/source.go:151-188` |
| check | Validate and scan | 1 | documented | `internal/ci/ci.go:174-226` |
| docs | Generate docs | 1 | documented | `internal/ci/ci.go:232-249` |
| suite | Render and test | 1 | documented | `internal/ci/ci.go:111-124` |
| bundle | Checked bundle | 1 | documented | `internal/ci/ci.go:125-133` |

| ID | Source ID | Target ID | Label | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| e0 | source | render | Detect | documented | `internal/ci/source.go:151-188` |
| e1 | render | check | Validate | documented | `internal/ci/ci.go:174-226` |
| e2 | check | docs | Pass | documented | `internal/ci/ci.go:232-249` |
| e3 | docs | suite | Run | documented | `internal/ci/ci.go:111-124` |
| e4 | suite | bundle | Pass | documented | `internal/ci/ci.go:125-133` |

## Unresolved

The review branches have local execution evidence. A hosted run remains pending.

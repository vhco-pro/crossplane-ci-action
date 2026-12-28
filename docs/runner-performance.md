# Build and setup measurements

Measured locally on 28 December 2026 on Linux x64 with eight available logical CPUs and Go 1.27.5. The benchmark used the CI review commit [7b2fbb1](https://github.com/vhco-pro/crossplane-ci-action/commit/7b2fbb1b9feb3782c60dbf5b28a80a105b1f7b49) and the [CD review commit](https://github.com/vhco-pro/crossplane-cd-action/commit/1d82c37e0b71fb626b61d47f8c93360fdf536d43). The toolchain was already installed. The cold pass started with empty Go build and module caches. The warm passes reused those caches. Each pass built the CI runner, the installer and the CD runner in that order with the commands in their actions.

| Build | Cold | Warm 1 | Warm 2 | Warm 3 |
| --- | ---: | ---: | ---: | ---: |
| CI runner | 32.188 s | 0.383 s | 0.501 s | 0.813 s |
| Installer | 4.681 s | 0.255 s | 0.826 s | 0.648 s |
| CI total | 36.869 s | 0.638 s | 1.327 s | 1.461 s |
| CD runner | 4.434 s | 0.155 s | 0.756 s | 0.366 s |

The CD measurement followed the CI build and reused its cache. A separate GitHub-hosted release job starts on another runner, so its cold build time needs a separate measurement.

The updated installer took 1.55 seconds to stage four verified executables on a simulated self-hosted runner. The same machine took 51.88 seconds to run the fresh setup path, including downloads and engine extraction. The Docker image was already present. Both runs produced byte-identical executables. These single measurements exclude Go setup, Helm setup, Crossplane CLI setup and the chart tests.

## When to publish binaries

The current action builds the reviewed source directly. To evaluate binaries, measure a fresh job that downloads both executables and verifies their release checksums against the time spent compiling them. Include the download, verification and fallback path. The relevant comparison is the total time until the job can start validating the chart.

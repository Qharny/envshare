# Contributing to envshare

## Branches

| Branch | What it holds |
|---|---|
| `main` | Released code. The default branch: the Homebrew tap, the Scoop bucket and `install.sh` are read from here. Only `dev` (or a hotfix) is merged into it |
| `dev` | Work that is finished and tested but not released yet. Feature branches start here and merge back here |
| `feat/<name>` | One feature, e.g. `feat/gitlab-keys`. From `dev`, merged into `dev` |
| `fix/<name>` | One bug fix, e.g. `fix/merge-crlf`. From `dev`; for an urgent fix to a release, from `main`, then merged into both |

Use short, lowercase, hyphenated names.

```bash
git switch dev && git pull
```

```bash
git switch -c feat/my-feature
```

Open the pull request against `dev`. CI runs on every push and pull request
and has to pass.

## Releasing

1. Merge `dev` into `main`.
2. Bump `version:` in `packages/envshare_cli/pubspec.yaml` and `cliVersion` in
   `packages/envshare_cli/lib/src/runner.dart` to the same value.
3. Tag `main` and push the tag:

```bash
git tag v0.1.0 && git push origin v0.1.0
```

The release workflow builds the binaries, publishes the GitHub release and
the relay image, and commits the Homebrew and Scoop manifests to `main`.

## Before you open a pull request

```bash
dart format packages/ && dart analyze --fatal-infos packages/envshare_core packages/envshare_cli packages/envshare_relay
```

```bash
(cd packages/envshare_core && dart test) && (cd packages/envshare_cli && dart test) && (cd packages/envshare_relay && dart test)
```

CI also measures line coverage and fails below 95% (core), 80% (CLI) or
90% (relay). To see it locally:

```bash
dart pub global activate coverage && (cd packages/envshare_cli && dart pub global run coverage:test_with_coverage --out coverage) && python3 tool/coverage_report.py packages/envshare_cli/coverage/lcov.info
```

Tests live next to each package: `test/` for unit tests and flows, and in
the CLI, `test/unit/` for single classes with mocked HTTP and temporary
directories.

If you change the wire format, regenerate the reference vector with
`packages/envshare_core/tool/reference_envelope.py` and update
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) in the same change.

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).

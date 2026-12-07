# Repository Guidelines

## Project Structure & Module Organization

`gnark` is a Go module (`go.mod`) centered on zk-SNARK circuit compilation and proving.

- `frontend/`: circuit definition APIs and R1CS/SCS builders.
- `backend/`: proving systems (`groth16`, `plonk`), witness handling, and Solidity verifier export (`solidity`, `backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go`).
- `constraint/`: constraint-system representations, solver, and transforms.
- `std/`: reusable circuit gadgets and cryptographic primitives.
- `gkr/`: standalone GKR prover and verifier (and `std/gkrapi/` for in-circuit GKR).
- `test/` and `*_test.go`: integration and package-level tests.
- `examples/`: runnable examples (also exercised in CI).
- `internal/`: non-public helpers (including `internal/regression_tests`, `internal/security_tests`, and fuzz utilities).
- `docs/`, `audits/`: user docs and audit artifacts.

## Build, Test, and Development Commands

Use the Go version specified in `go.mod` (CI currently runs Go `1.27.x`; `go.mod` declares the minimum).

- `go test -short ./...`: fast baseline across packages (**note:** under `-short`, `CheckCircuit` runs only the `big.Int` test engine with no R1CS/SCS compilation; root `TestVersion` in `version_test.go` calls `git ls-remote` and requires network — pass `-skip '^TestVersion$'` offline).
- `go test -short -tags=release_checks,solccheck .`: root checks used in CI (requires `solc` and network for `TestVersion`).
- `go test -short -tags=prover_checks ./test/... ./examples/...`: heavier prover paths (matches CI).
- `go test -run=NONE -fuzz=FuzzIntcomp32 -fuzztime=10s ./internal/backend/ioutils`: fuzz target used in PR CI (`30s` on push).
- `go generate ./...`: required check; generated files must not introduce unexpected diffs.
- `go tool goimports -w .` and `gofmt -w .`: formatting/import normalization.
- `golangci-lint run -v --timeout=5m`: static analysis (matches CI config).

## Coding Style & Naming Conventions

Follow idiomatic Go:

- Format with `go tool goimports -w .` first, then `gofmt -w .` if needed.
- Use Go naming conventions: exported `CamelCase`, unexported `camelCase`.
- Keep package boundaries clear (`internal/` stays private).
- Name tests in `*_test.go`; prefer table-driven tests for circuit/API variants.

## Testing Guidelines

Every behavior change should include or update tests. Prioritize:

- unit tests near changed code,
- regression tests for bug fixes (see `internal/regression_tests` and `internal/security_tests`),
- compiled R1CS/SCS coverage (without `-short`, or explicit `frontend.Compile` + `ccs.Solve`) when modifying `backend/`, `frontend/`, or `std/`.

Run at least `go test -short ./...` locally before opening a PR (or `go test -short -skip '^TestVersion$' ./...` offline).

## Commit & Pull Request Guidelines

Commit titles follow Conventional Commits (configured in `.gitlint`), e.g.:

- `feat: add Version() shortcut on proving key`
- `fix: correct raw key encoding path`

For PRs, include clear purpose, linked issues when relevant, and test evidence. CI enforces formatting, lint, generated-file cleanliness, and test suites. Formatting-only or trivial non-code changes are usually not accepted; batch them into substantive updates.

## Security & Reporting

Do not open public issues for vulnerabilities. Follow `SECURITY.md` for responsible disclosure, and consult the security docs for consistent scope, reporting, and fix expectations:

- `docs/security/threat_model.md` — soundness/completeness/ZK priorities, evidence ladder, documented API contracts, severity rubric, and non-goals (no side-channel guarantees)
- `docs/security/report_guidelines.md` — report layout, sibling-check checklist, and reproducer format
- `docs/security/patch_guidelines.md` — sibling-complete fixes, template ownership, regression tests, and commit rules

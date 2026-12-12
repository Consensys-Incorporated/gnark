# Patch Guidelines: `gnark`

## Size and scope of a fix

- Address the root cause across every affected sibling: curves (`BN254`, `BLS12-381`, `BLS12-377`, `BW6-761`), small fields (`BabyBear`, `KoalaBear`, `MamaBear`), `G1`/`G2`, `R1CS`/Groth16 and `SCS`/PLONK, standalone/in-circuit `GKR`, emulated vs native paths, and Go vs Solidity verifier templates. Do not special-case only the reproducer input.
- Keep the diff minimal and focused on the root cause; avoid unrelated refactoring, renaming, or formatting churn in untouched files.
- Do not introduce new external module dependencies.

## Generated vs hand-written code

- Go code generated via `go generate ./...` (e.g., from `internal/generator/backend/template/zkpschemes/`) carries a `// Code generated` header on the Go file; when editing generator templates, include clean regenerated output with no unexpected diffs.
- Solidity verifier contract templates in `backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go` are **hand-written Go files** (any `Code generated` comment inside the template string belongs to the emitted `.sol` output). Update matching golden fixtures in `backend/solidity/testdata/` when exported contract output changes.

## Circuit design and code style

- Follow idiomatic `gnark` patterns: prefer variadic `api.Add(...)` on `frontend.API` (and `Field.Sum(...)` on `emulated.Field`) over chained binary additions, hint-and-verify where appropriate, and avoid unnecessary constraints.
- When known, include the before/after constraint-count delta (or gas delta for Solidity verifiers) in the patch description.
- Changed Go files are `goimports`- and `gofmt`-clean (CI also enforces `golangci-lint` per `.golangci.yml`; note `golangci-lint` is not preinstalled in offline scanner environments).
- Keep comments concise and sparse: explain constraint invariants or non-obvious soundness requirements ("why"), not what each line does.

## Tests

- Every fix includes a deterministic regression test that fails before the fix and passes after it, placed in the nearest `*_test.go`, `internal/regression_tests/`, or `internal/security_tests/` (for security advisories).
- Circuit/gadget soundness regressions exercise compiled `R1CS` and `SCS` (via `frontend.Compile` + `ccs.Solve` with `solver.OverrideHint`, or `test.NewAssert(t).CheckCircuit` without `-short`), not only the `test.IsSolved` engine.
- Completeness fixes test the boundary/degenerate valid inputs explicitly.
- Solidity verifier fixes include a regression covering the changed curve, backend (Groth16/PLONK), and commitment mode under `-tags=release_checks,solccheck`.

## Branch and commit message

- Base the patch against `master` as a clean single commit.
- Use a Conventional Commits subject line (configured in `.gitlint`), preferably lowercase imperative with no trailing period, e.g.:
  `fix(std/algebra): handle infinity in emulated G2 addition`
- Include a short commit body explaining the root cause, why the fix resolves it, and any constraint-count or gas impact.

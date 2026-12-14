# Security Report Guidelines: `gnark`

## Layout and length

Keep the report concise (roughly one to two pages, plus the reproducer), using these sections in order:

1. `## Summary`
2. `## Problem Explanation and Root Cause`
3. `## Affected Surface and Non-Affected Siblings`
4. `## Minimal Reproducer`
5. `## Comparison with Specifications and Similar Frameworks` (optional, best-effort)
6. `## Suggested Fix and Tradeoffs`

## What every report should state

### Summary
- Two to four sentences stating what goes wrong (e.g., soundness violation, witness-confidentiality leak, completeness failure, verifier mismatch), the expected behavior, and the observed effect.
- Commit SHA (or tagged release), Go version, and `solc` version if Solidity verifiers are involved.

### Problem Explanation and Root Cause
- Exact repository-relative `file:line` references and symbol names (plus the generator template path if the file is generated; note that Solidity verifier templates in `backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go` are hand-written).
- Which constraint, range/canonical check, deferred callback, verifier equation, or hint validation is missing or flawed, and why that breaks soundness, zero-knowledge, completeness, or the referenced spec.
- State the public API call path and any circuit/option preconditions.

### Affected Surface and Non-Affected Siblings
- List the affected packages/symbols and note which applicable siblings were **checked and confirmed unaffected** vs **not checked**:
  - Curves (`BN254`, `BLS12-381`, `BLS12-377`, `BW6-761`) and small fields (`BabyBear`, `KoalaBear`, `MamaBear`).
  - Constraint builders & pairing backends (`R1CS`/Groth16, `SCS`/PLONK), standalone vs in-circuit `GKR`, and small-field compilation.
  - Go verifier vs exported Solidity verifier (BN254 & BLS12-381, with and without commitments, compressed vs uncompressed proofs).
  - Algebraic variants: `G1` vs `G2`, emulated vs native, classic GLV vs fake-GLV, complete vs incomplete formulas, `ScalarMul` vs `MultiScalarMul`/`JointScalarMul`.
  - Other callers within `std/` or `backend/`.

### Minimal Reproducer
- Provide evidence appropriate to the claim as a minimal, self-contained Go test (`func TestRepro(t *testing.T)`) using public APIs and existing dependencies, and **state explicitly which layer ran**:
  - **Circuit/gadget soundness or completeness:** reproduce on compiled R1CS and/or SCS via `frontend.Compile` (`r1cs.NewBuilder`, `scs.NewBuilder`) and `ccs.Solve` (using `solver.OverrideHint` for malicious hint outputs — not `solver.WithHints`). If only `test.IsSolved` (with `test.WithReplacementHint`) was run, label it explicitly as test-engine triage only.
  - **Backend or Solidity verifier:** demonstrate the defect via Go `Verify`, `solcheck.Verify` under `-tags=release_checks,solccheck`, or the relevant prover/verifier call.
  - **Crashes, DoS, races, or confidentiality leaks:** provide the panic/OOM/race trace or witness-recovery demonstration.

### Comparison with Specifications and Similar Frameworks (optional, best-effort)
- If known from specifications (e.g., EIP-196/197/2537/4844, Groth16/PLONK/GKR papers) or comparable ZK frameworks (e.g., halo2, circom/circomlib, arkworks, Noir, SP1/Plonky3), briefly note how they handle the same case.
- Only include comparisons you are confident about; if uncertain or working offline without reference code, omit this section or state what could not be checked rather than guessing.

### Suggested Fix and Tradeoffs
- Brief description of the recommended fix, including expected constraint-count changes (or gas changes for Solidity verifiers) and any API or compatibility tradeoffs.

## Style

- Title format: `<package>: <concise summary of defect>` (e.g., `std/evmprecompiles: missing canonical check in ecRecover`).
- One report per root cause; list every affected curve, builder, or backend in that report.
- Plain, factual, technical language; state precisely what the reproducer demonstrates and any preconditions required.

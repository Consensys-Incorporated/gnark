# Threat Model: `gnark`

## What this project does and where untrusted input enters

`gnark` is a Go zk-SNARK library for defining arithmetic circuits (`frontend/`), compiling them to R1CS and SCS constraint systems (`constraint/`), proving and verifying with Groth16 and PLONK (`backend/groth16`, `backend/plonk`), exporting Solidity verifiers (`backend/solidity`, `backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go`), running GKR protocols (`gkr/`, `std/gkrapi`), and providing reusable circuit gadgets (`std/`).

### Trust boundaries

- **Untrusted / adversarial prover (soundness boundary):**
  - All private witness values and **all hint outputs** — hints run outside the constraint system, so an adversarial prover can return arbitrary field elements from any hint.
  - Serialized proofs, commitment openings, and public witness inputs submitted to Go verifiers (`groth16.Verify`, `plonk.Verify`, `gkr` verifiers) and exported Solidity verifiers.
  - Prover-supplied Fiat-Shamir transcript inputs and recursive proof witnesses (`std/recursion`).
  - **Untrusted ceremony contributions** verified in `backend/groth16/<curve>/mpcsetup` (`phase1.go`, `phase2.go`).
- **Honest prover with valid inputs (completeness & witness-confidentiality boundary):**
  - Valid public and private witness assignments within a circuit's or gadget's documented domain must satisfy compiled constraints and verify under Groth16 and PLONK.
  - Under the documented zero-knowledge proving mode, proofs and commitments must not leak private witness values.
- **Trusted artifacts:**
  - Circuit definitions (`frontend.Circuit`), deterministic compilation (`frontend.Compile` -> `ccs`), honestly randomized setup (`groth16.Setup`), and final trusted-setup keys (`pk`, `vk`, SRS). Malformed hand-edited serialized `ccs`/`pk`/`vk` bytes are not a primary attack surface.

## Security properties and high-value attack classes

1. **Soundness (highest priority):** A malicious prover must not be able to satisfy compiled constraints or produce a verifying proof for a false statement.
   - **Under-constrained gadgets & native-field traps (`std/`):** missing range checks, bit-decomposition aliasing without `< r`, `Div` with `0/0` and `Inverse(0)`, comparison gadgets on values above half the field, unvalidated hint outputs, unconstrained quotient/remainder/inverse/limb decompositions, missing point-on-curve or subgroup checks, incomplete EC addition / point-at-infinity edge cases, log-derivative lookup soundness when queries approach small-field characteristic, constant-path vs variable-path divergence, `Commit`-derived challenges not binding all checked values.
   - **Emulated arithmetic (`std/math/emulated`):** non-canonical elements (`>= p`) produced by width-only `Reduce` reaching consumers that require canonical representation (limb-wise equality, `ToBits` vs `ToBitsCanonical`, `IsZero`, lookup/selector keys, limb hashing, public-input packing in `std/recursion`); limb overflow/carry bugs.
   - **Deferred finalization (`internal/circuitdefer`):** range checks, lookups, multicommit, and emulated multiplications finalize in `callDeferred` after `Define` (`frontend/compile.go`, `test/engine.go`); verify ordering and completeness of deferred callbacks.
   - **Proving systems, GKR, & MPC setup (`backend/`, `gkr/`):** Groth16 and PLONK prover/verifier equations, commitment integration, Fiat-Shamir binding and domain separation, `backend/groth16/*/mpcsetup` contribution verification, GKR sumcheck and wiring (`gkr/`, `std/gkrapi`, `internal/gkr`).
   - **Solidity verifiers (`backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go`):** canonical `< r` checks on public inputs, point-on-curve/non-zero checks, precompile `staticcall` success and return-size checks, calldata length/offset malleability, public-input count checks, compressed-proof entry points, commitment verification, and hash-to-field/challenge-hash parity with the Go prover (`solidity.WithProverTargetSolidityVerifier`).
   - **Compiler & constraint builders (`frontend/`, `constraint/`):** R1CS (`frontend/cs/r1cs`) and SCS (`frontend/cs/scs`) builders, blueprints, and solver transforms must never drop or weaken constraints.
2. **Witness confidentiality / zero-knowledge (high priority):** Proofs and commitments must not leak private witness values under the documented proving mode (independent of timing side-channels).
3. **Completeness (high priority):** Valid witnesses within the documented input domain must never be rejected by compiled R1CS/SCS solving or proving/verification (`0`, `1`, `p-1`, empty slices, infinity, max bitwidths, limb carry/overflow, accidental zero divisors or `AssertIsDifferent` collisions).
4. **Specification correctness:** Gadgets matching external specs (`std/evmprecompiles`, `std/hash`, `std/permutation`, `std/signature`, `std/algebra`, `std/recursion`, Solidity verifiers) must match the referenced EIP, RFC, or paper.
5. **Concurrency safety:** No data races or shared-state corruption in proving, verifying, constraint solving, or shared caches/pools.

## Components and ownership

- **Highest priority:**
  - Pairing proving systems (`backend.GROTH16`, `backend.PLONK`): `backend/groth16/` (including `mpcsetup`), `backend/plonk/`, `backend/witness/`
  - Solidity verifiers (**BN254 and BLS12-381 only**): hand-written contract templates live in `backend/{groth16,plonk}/{bn254,bls12-381}/solidity.go` (note: a `Code generated` notice inside the template string describes the emitted `.sol`, not the `.go` file); Go exporter generators live in `internal/generator/backend/template/zkpschemes/`; golden fixtures in `backend/solidity/testdata/`
  - Compiler & constraint systems: `frontend/`, `constraint/` (including `constraint/solver`, small fields `constraint/{babybear,koalabear,mamabear}`)
  - Standalone & in-circuit GKR (not a `backend.ID`): `gkr/` (`bn254`, `bls12-381`, `bls12-377`, `bw6-761`, `koalabear`, `mamabear`), `internal/gkr/`, `std/gkrapi/`
  - Standard library (`std/`): `std/math/{emulated,bits,bitslice,cmp,polynomial,uints}`, `std/algebra/{emulated,native}`, `std/evmprecompiles`, `std/recursion/{groth16,plonk,sumcheck}`, `std/commitments/{kzg,pedersen}`, `std/multicommit`, `std/lookup/logderivlookup`, `std/rangecheck`, `std/signature/{ecdsa,eddsa,bls}`, `std/hash`, `std/permutation`, `std/fiat-shamir`, `std/conversion`, `std/selector`, `std/accumulator`, `std/polynomial`, `std/compress`, `std/internal`
  - Small-field backends: `backend/plonk/{koalabear,mamabear}` (small fields do not support pairing-based backends)
- **Out of scope:**
  - `backend/accelerated/icicle/` and `backend/accelerated/webgpu/` (experimental GPU backends; scanner VM has no GPU)
  - `test/unsafekzg/` (intentionally insecure test-only SRS generator)
  - `examples/`, `profile/`, `debug/`, `audits/`, `docs/`

## How to exercise it (evidence ladder & offline run-book)

| Evidence layer | What it actually runs | Command / Go API | Use for |
|---|---|---|---|
| 1. Test engine (triage only) | `big.Int` interpreter of `frontend.API`; **no R1CS/SCS compilation**, constant folding off by default, marked experimental (`test/engine.go`) | `test.IsSolved(c, w, field, test.WithReplacementHint(solver.GetHintID(h), evil))` or `go test -short ./std/...` | Fast triage only — **never** sole evidence of compiled soundness/completeness |
| 2. Compiled R1CS & SCS solver (required for circuit/gadget claims) | Compiles real R1CS & SCS constraints (including deferred callbacks) and solves witness; fast, no setup/proving | `ccs, _ := frontend.Compile(field, r1cs.NewBuilder, c)` (and `scs.NewBuilder`) then `ccs.Solve(w, solver.OverrideHint(solver.GetHintID(h), evil))`; or `assert.CheckCircuit(c, test.WithValidAssignment(w), test.WithSolverOpts(solver.OverrideHint(...)), test.NoTestEngine())` **without `-short`** | Proving circuit/gadget soundness or completeness bugs |
| 3. Full prover / verifier (Go) | Setup + Prove + Verify on pairing/small-field backends | `go test -p 1 -parallel 1 -tags=prover_checks -run '<Re>' ./backend/...` | Backend, commitment, or ZK bugs |
| 4. Exported Solidity verifier | `solc` + `abigen` + `go-ethereum` simulated EVM (BN254 & BLS12-381) | `go test -p 1 -parallel 1 -tags=release_checks,solccheck -run '<Re>' ./backend/solidity` | Solidity verifier bugs |
| 5. Race detector (concurrency only) | Data-race instrumentation on package tests; no extra evidence about soundness or completeness | `go test -race -short -run '<Re>' ./frontend/... ./constraint/... ./backend/groth16 ./backend/plonk` | Property 5 (concurrency safety); pair with a layer-3 reproducer if the race corrupts proofs |

### Critical testing pitfalls on the 2-CPU / 8-GB offline VM

- **Do not use `solver.WithHints` to override a hint:** `solver.WithHints` keeps the existing hint on duplicate ID (`constraint/solver/options.go`). Use `solver.OverrideHint` for compiled solving and `test.WithReplacementHint` for `test.IsSolved`.
- **Under `-short`, `CheckCircuit` compiles ZERO backends:** `-short` selects `testEngineChecks` (`backends: []`). Drop `-short` (or call `frontend.Compile` + `ccs.Solve` directly) to test compiled R1CS/SCS. Curve sets per profile (`test/assert_profile.go`): `-short` and default run BN254 and BLS12-381; `-tags=prover_checks` adds BW6-761; `-tags=release_checks` adds BW6-761 and BLS12-377. On a lower profile, pass `test.WithCurves(...)` to cover BW6-761 or BLS12-377.
- **Skip `TestVersion` offline:** `version_test.go` runs `git ls-remote` against GitHub even under `-short`. Always pass `-skip '^TestVersion$'` if running tests on `.` or `./...`.
- **Avoid OOM/timeouts:** Never run `.` or `./...` under `release_checks` or `prover_checks`. Always scope with a package path, `-run '<filter>'`, and `-p 1 -parallel 1` for prover/Solidity tests.

## Severity rubric

Precedence: a soundness break in a supported configuration (default or documented option) is **Critical**; flaws reachable only under unsupported/misused caller patterns are **Low** unless triggered by an internal `gnark` caller.

- **Critical:**
  - Soundness bug in a supported configuration allowing a malicious prover to satisfy compiled constraints or forge a verifying proof for a false statement — including under-constrained circuits/gadgets reachable via malicious hints or witness choices, broken Groth16/PLONK/GKR/Solidity verifier checks, broken `mpcsetup` contribution verification, broken recursive verifiers (`std/recursion`), or broken EVM precompile gadgets (`std/evmprecompiles`).
  - Compiler or constraint-system bug that silently drops or weakens constraints.
- **High:**
  - Witness-confidentiality / zero-knowledge violation leaking private witness values under the documented proving mode.
  - Completeness bug rejecting valid witnesses in standard gadgets, compiler, or backends.
  - Cryptographic output mismatch against a referenced EIP/RFC/spec in `std/` or `backend/`.
  - Unintended proof or verifier malleability (Go or Solidity), excluding standard Groth16 proof rerandomization.
  - Data race corrupting proofs or verification outcomes.
- **Medium:**
  - Soundness or completeness bug requiring exotic/unsupported configurations that still affect a reachable API path.
  - Panic, OOM, or excessive resource consumption when deserializing untrusted proofs or public witnesses in verifier paths.
  - Compiler or solver bug that fails loudly (error/panic) rather than silently producing an under-constrained circuit.
- **Low:**
  - Issues reachable only via documented misuse/antipatterns (e.g., passing `emulated.ValueOf` as an in-circuit constant, hand-constructing uninitialized circuit structs bypassing `frontend.Compile`).
  - Panic or poor error handling on malformed serialized trusted artifacts (`ccs`, `pk`, `vk`).
  - Redundant constraints (performance only) or minor API/error-message defects.

## Documented contracts, tradeoffs, and anything to leave alone

- **Documented API contracts (report internal `gnark` callers that violate them, not the contract itself):**
  - **GKR `Verify` (`gkr/<curve>/gkr.go`):** A `nil` error from `Verify` is NOT full acceptance — callers must call `Claims.Check` on every returned claim (including exported inputs under `gkrapi.ConsolidateNone`) and seed the transcript hasher with circuit, schedule, instance count, and I/O columns.
  - **`emulated.Field.Reduce` vs `ReduceStrict` (`std/math/emulated/field_reduce.go`):** `Reduce` bounds limb width and may output values $\ge p$ (returning input unchanged when `overflow == 0`). Only non-canonical values reaching canonical-requiring operations are defects.
  - **PLONK statistical ZK is opt-in:** Enabled via `backend.WithStatisticalZeroKnowledge()`; its absence under default PLONK options is by design.
  - **Groth16 proof rerandomization:** Groth16 proofs are rerandomizable by design; do not report standard rerandomization as malleability.
  - **Groth16 Solidity commitment limit:** The Groth16 Solidity exporter intentionally rejects circuits with more than one commitment (`TestExportSolidityCommitmentCount`).
- **No side-channel or constant-time guarantees:** `gnark` does not guarantee constant-time execution or resistance to timing, cache, power, or memory side-channels.
- **Known curve security estimates:** BN254 is supported for Ethereum EVM compatibility despite tighter concrete bounds ([ePrint 2026/2831](https://eprint.iacr.org/2026/2831): conditional STNFS scalar-instruction estimate ~$2^{95.4}$; [CurveSmash](https://www.yukon.org/curvesmash): below 80 bits under its separate benchmark normalization); BLS12-381 (~$2^{120.4}$ scalar instructions in ePrint 2026/2831) is likewise an accepted curve choice. Do not report generic curve-strength warnings.
- **Upstream `gnark-crypto` bugs:** If the root cause lies inside `gnark-crypto`, report it against `gnark-crypto` (or note the upstream root cause if the defect is in `gnark`'s integration).
- **Unsafe test helpers & GPU backends:** `test/unsafekzg`, `backend/accelerated/icicle`, and `backend/accelerated/webgpu` are out of scope.
- **Serialization stability & caller antipatterns:** Serialized formats are not stable across versions; `emulated.ValueOf` in-circuit constants and uninitialized structs bypassing `frontend.Compile` are caller misuse unless triggered by an internal `gnark` caller.

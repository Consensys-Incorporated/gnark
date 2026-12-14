package kzg

// Regression tests for the point additions in the folding steps of
// FoldProofsMultiPoint, fold and FoldProof.
//
// Each sum there involves points from the proof, which can be equal or (0,0).
// The incomplete [sw_emulated.Curve.Add] does not handle these cases.
//
// The wrong-opening tests check that openings to wrong values are rejected,
// also with a replaced slope hint. The completeness tests use honest openings
// and the default hints.

import (
	"crypto/rand"
	"math/big"
	mrand "math/rand"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	fp_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	fr_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/recursion"
	"github.com/consensys/gnark/test"
)

// twoPointsCircuit runs BatchVerifyMultiPoints on two openings over emulated
// BN254.
type twoPointsCircuit struct {
	Vk      VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine]
	Digests [2]Commitment[sw_bn254.G1Affine]
	Proofs  [2]OpeningProof[emulated.BN254Fr, sw_bn254.G1Affine]
	Points  [2]emulated.Element[emulated.BN254Fr]
}

func (c *twoPointsCircuit) Define(api frontend.API) error {
	v, err := NewVerifier[emulated.BN254Fr, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](api)
	if err != nil {
		return err
	}
	return v.BatchVerifyMultiPoints(c.Digests[:], c.Proofs[:], c.Points[:], c.Vk)
}

func twoPointsAssignment(t *testing.T, vk kzg_bn254.VerifyingKey, digests [2]kzg_bn254.Digest, proofs [2]kzg_bn254.OpeningProof, points [2]fr_bn254.Element) *twoPointsCircuit {
	t.Helper()
	var a twoPointsCircuit
	var err error
	if a.Vk, err = ValueOfVerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine](vk); err != nil {
		t.Fatal(err)
	}
	for i := range digests {
		if a.Digests[i], err = ValueOfCommitment[sw_bn254.G1Affine](digests[i]); err != nil {
			t.Fatal(err)
		}
		if a.Proofs[i], err = ValueOfOpeningProof[emulated.BN254Fr, sw_bn254.G1Affine](proofs[i]); err != nil {
			t.Fatal(err)
		}
		if a.Points[i], err = ValueOfScalar[emulated.BN254Fr](points[i]); err != nil {
			t.Fatal(err)
		}
	}
	return &a
}

// TestBatchVerifyMultiPointsZeroAndConstant is the completeness regression:
// honest openings of the zero polynomial (commitment and quotient (0,0)) and of
// constant polynomials (quotient (0,0), possibly equal commitments) must be
// accepted.
func TestBatchVerifyMultiPointsZeroAndConstant(t *testing.T) {
	alpha, err := rand.Int(rand.Reader, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	srs, err := kzg_bn254.NewSRS(kzgSize, alpha)
	if err != nil {
		t.Fatal(err)
	}
	var c fr_bn254.Element
	c.SetRandom()
	random := make([]fr_bn254.Element, polynomialSize)
	for i := range random {
		random[i].SetRandom()
	}
	zero := []fr_bn254.Element{{}}
	constant := []fr_bn254.Element{c}
	for _, tc := range []struct {
		name  string
		polys [2][]fr_bn254.Element
	}{
		{"zero,random", [2][]fr_bn254.Element{zero, random}},
		{"random,zero", [2][]fr_bn254.Element{random, zero}},
		{"zero,constant", [2][]fr_bn254.Element{zero, constant}},
		{"constant,zero", [2][]fr_bn254.Element{constant, zero}},
		{"constant,constant", [2][]fr_bn254.Element{constant, constant}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var digests [2]kzg_bn254.Digest
			var proofs [2]kzg_bn254.OpeningProof
			var points [2]fr_bn254.Element
			for i := range tc.polys {
				points[i].SetRandom()
				if digests[i], err = kzg_bn254.Commit(tc.polys[i], srs.Pk); err != nil {
					t.Fatal(err)
				}
				if proofs[i], err = kzg_bn254.Open(tc.polys[i], points[i], srs.Pk); err != nil {
					t.Fatal(err)
				}
			}
			if err := kzg_bn254.BatchVerifyMultiPoints(digests[:], proofs[:], points[:], srs.Vk); err != nil {
				t.Fatalf("native verifier rejects honest openings: %v", err)
			}
			a := twoPointsAssignment(t, srs.Vk, digests, proofs, points)
			if err := test.IsSolved(&twoPointsCircuit{}, a, ecc.BN254.ScalarField()); err != nil {
				t.Fatalf("honest openings rejected: %v", err)
			}
		})
	}
}

// singlePointFoldCircuit runs FoldProofsMultiPoint directly on a single opening
// followed by the pairing check.
type singlePointFoldCircuit struct {
	Vk     VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine]
	Digest Commitment[sw_bn254.G1Affine]
	Proof  OpeningProof[emulated.BN254Fr, sw_bn254.G1Affine]
	Point  emulated.Element[emulated.BN254Fr]
}

func (c *singlePointFoldCircuit) Define(api frontend.API) error {
	v, err := NewVerifier[emulated.BN254Fr, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](api)
	if err != nil {
		return err
	}
	v.pairing.AssertIsOnG1(&c.Digest.G1El)
	v.pairing.AssertIsOnG1(&c.Proof.Quotient)
	foldedDigest, foldedQuotients, err := v.FoldProofsMultiPoint(
		[]Commitment[sw_bn254.G1Affine]{c.Digest},
		[]OpeningProof[emulated.BN254Fr, sw_bn254.G1Affine]{c.Proof},
		[]emulated.Element[emulated.BN254Fr]{c.Point},
		c.Vk,
	)
	if err != nil {
		return err
	}
	return v.pairing.PairingCheck(
		[]*sw_bn254.G1Affine{foldedDigest, foldedQuotients},
		[]*sw_bn254.G2Affine{&c.Vk.G2[0], &c.Vk.G2[1]},
	)
}

// TestFoldProofsMultiPointSingle checks that FoldProofsMultiPoint handles a
// single opening (previously panicked indexing randomNumbers[1]) for random,
// zero, constant, and invalid openings.
func TestFoldProofsMultiPointSingle(t *testing.T) {
	alpha, err := rand.Int(rand.Reader, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	srs, err := kzg_bn254.NewSRS(kzgSize, alpha)
	if err != nil {
		t.Fatal(err)
	}
	var c fr_bn254.Element
	c.SetRandom()
	random := make([]fr_bn254.Element, polynomialSize)
	for i := range random {
		random[i].SetRandom()
	}
	for _, tc := range []struct {
		name     string
		poly     []fr_bn254.Element
		tamper   bool
		wantFail bool
	}{
		{"random", random, false, false},
		{"zero", []fr_bn254.Element{{}}, false, false},
		{"constant", []fr_bn254.Element{c}, false, false},
		{"wrong_eval", random, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var point fr_bn254.Element
			point.SetRandom()
			digest, err := kzg_bn254.Commit(tc.poly, srs.Pk)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := kzg_bn254.Open(tc.poly, point, srs.Pk)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tamper {
				var one fr_bn254.Element
				one.SetOne()
				proof.ClaimedValue.Add(&proof.ClaimedValue, &one)
			}
			var a singlePointFoldCircuit
			if a.Vk, err = ValueOfVerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine](srs.Vk); err != nil {
				t.Fatal(err)
			}
			if a.Digest, err = ValueOfCommitment[sw_bn254.G1Affine](digest); err != nil {
				t.Fatal(err)
			}
			if a.Proof, err = ValueOfOpeningProof[emulated.BN254Fr, sw_bn254.G1Affine](proof); err != nil {
				t.Fatal(err)
			}
			if a.Point, err = ValueOfScalar[emulated.BN254Fr](point); err != nil {
				t.Fatal(err)
			}
			err = test.IsSolved(&singlePointFoldCircuit{}, &a, ecc.BN254.ScalarField())
			if tc.wantFail && err == nil {
				t.Fatal("invalid single opening was accepted")
			}
			if !tc.wantFail && err != nil {
				t.Fatalf("valid single opening was rejected: %v", err)
			}
		})
	}
}

// TestFoldProofZeroDigest is the completeness regression for FoldProof: a
// batch opening in which the first commitment is (0,0) (zero polynomial) must
// fold to the same digest as the native FoldProof.
func TestFoldProofZeroDigest(t *testing.T) {
	alpha, err := rand.Int(rand.Reader, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	srs, err := kzg_bn254.NewSRS(kzgSize, alpha)
	if err != nil {
		t.Fatal(err)
	}
	var polynomials [10][]fr_bn254.Element
	var coms [10]kzg_bn254.Digest
	for i := range polynomials {
		polynomials[i] = make([]fr_bn254.Element, polynomialSize)
		if i != 0 { // polynomials[0] is the zero polynomial
			for j := range polynomials[i] {
				polynomials[i][j].SetRandom()
			}
		}
		if coms[i], err = kzg_bn254.Commit(polynomials[i], srs.Pk); err != nil {
			t.Fatal(err)
		}
	}
	if !coms[0].IsInfinity() {
		t.Fatal("commitment to the zero polynomial is not (0,0)")
	}
	var point fr_bn254.Element
	point.SetRandom()
	// same hash parametrisation as TestFoldProof
	target := new(big.Int).Lsh(big.NewInt(1), uint(((ecc.BLS12_381.ScalarField().BitLen()+7)/8)*8-8))
	h, err := recursion.NewShort(ecc.BLS12_381.ScalarField(), target)
	if err != nil {
		t.Fatal(err)
	}
	batchOpeningProof, err := kzg_bn254.BatchOpenSinglePoint(polynomials[:], coms[:], point, h, srs.Pk)
	if err != nil {
		t.Fatal(err)
	}
	foldedProof, foldedDigest, err := kzg_bn254.FoldProof(coms[:], &batchOpeningProof, point, h)
	if err != nil {
		t.Fatal(err)
	}

	var assignment FoldProofTest[emulated.BN254Fr, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]
	if assignment.Point, err = ValueOfScalar[emulated.BN254Fr](point); err != nil {
		t.Fatal(err)
	}
	for i := range coms {
		if assignment.Digests[i], err = ValueOfCommitment[sw_bn254.G1Affine](coms[i]); err != nil {
			t.Fatal(err)
		}
	}
	if assignment.BatchOpeningProof, err = ValueOfBatchOpeningProof[emulated.BN254Fr, sw_bn254.G1Affine](batchOpeningProof); err != nil {
		t.Fatal(err)
	}
	if assignment.ExpectedFoldedProof, err = ValueOfOpeningProof[emulated.BN254Fr, sw_bn254.G1Affine](foldedProof); err != nil {
		t.Fatal(err)
	}
	if assignment.ExpectedFoldedDigest, err = ValueOfCommitment[sw_bn254.G1Affine](foldedDigest); err != nil {
		t.Fatal(err)
	}
	var circuit FoldProofTest[emulated.BN254Fr, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]
	circuit.BatchOpeningProof.ClaimedValues = make([]emulated.Element[emulated.BN254Fr], len(coms))
	if err := test.IsSolved(&circuit, &assignment, ecc.BLS12_381.ScalarField()); err != nil {
		t.Fatalf("folding with a (0,0) digest: %v", err)
	}
}

// TestBatchVerifyMultiPointsWrongOpeningZeroCommitments: both commitments are (0,0)
// (the zero polynomial) and are opened to random nonzero values.
func TestBatchVerifyMultiPointsWrongOpeningZeroCommitments(t *testing.T) {
	srs, err := kzg_bn254.NewSRS(kzgSize, big.NewInt(123456789))
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(1)) //#nosec G404 -- deterministic test data
	for attempt := 0; attempt < 50; attempt++ {
		var digests [2]kzg_bn254.Digest // (0,0)
		var proofs [2]kzg_bn254.OpeningProof
		points := [2]fr_bn254.Element{frRand(rng), frRand(rng)}
		proofs[0].ClaimedValue = frRand(rng)
		proofs[1].ClaimedValue = frRand(rng)
		a := twoPointsAssignment(t, srs.Vk, digests, proofs, points)

		// Free slopes, in order: (1) folding the quotients (0,0)+(0,0), keep
		// the default 0 so the folded quotient stays (0,0); (2) folding the
		// digests (0,0)+(0,0), slope u gives D = (u², −u³). Then
		// foldedDigest = (D + T) + (0,0) with T = −[y₀+λ₁y₁]G. Choose u
		// such that (D + T).y = 0: adding (0,0) then gives (−(D+T).x, 0).
		var e fr_bn254.Element
		lambda := foldingChallenge(t, a)
		e.Mul(&proofs[1].ClaimedValue, &lambda).Add(&e, &proofs[0].ClaimedValue)
		var T bn254.G1Affine
		T.ScalarMultiplication(&srs.Vk.G1, e.BigInt(new(big.Int)))
		T.Neg(&T)
		u := zeroCommitmentSlope(&T, rng)
		if u == nil {
			continue
		}
		assertWrongOpeningRejected(t, a, []*big.Int{big.NewInt(0), u})
		return
	}
	t.Fatal("no suitable slope found")
}

// TestBatchVerifyMultiPointsWrongOpeningConstantCommitments: the commitments are
// [cᵢ]G (constant polynomials cᵢ) and are opened to −cᵢ instead of cᵢ.
func TestBatchVerifyMultiPointsWrongOpeningConstantCommitments(t *testing.T) {
	srs, err := kzg_bn254.NewSRS(kzgSize, big.NewInt(123456789))
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(2)) //#nosec G404 -- deterministic test data
	for attempt := 0; attempt < 50; attempt++ {
		var digests [2]kzg_bn254.Digest
		var proofs [2]kzg_bn254.OpeningProof // quotients (0,0)
		var c [2]fr_bn254.Element
		points := [2]fr_bn254.Element{frRand(rng), frRand(rng)}
		for i := range c {
			c[i] = frRand(rng)
			digests[i].ScalarMultiplication(&srs.Vk.G1, c[i].BigInt(new(big.Int)))
			proofs[i].ClaimedValue.Neg(&c[i])
		}
		a := twoPointsAssignment(t, srs.Vk, digests, proofs, points)

		// The folded digest is P = [c₀+λ₁c₁]G and the folded evaluations
		// commit to −P, so foldedDigest = P − (−P) = Add(P, P). Free slopes,
		// in order: (1) folding the quotients (0,0)+(0,0), keep 0; (2)
		// Add(P, P), slope s gives R = (s²−2Px, −s³+3Px·s−Py). Choose s with
		// R.y = 0; adding the folded quotients (0,0) then gives (−R.x, 0).
		var e fr_bn254.Element
		lambda := foldingChallenge(t, a)
		e.Mul(&c[1], &lambda).Add(&e, &c[0])
		var P bn254.G1Affine
		P.ScalarMultiplication(&srs.Vk.G1, e.BigInt(new(big.Int)))
		s := constantCommitmentSlope(&P, rng)
		if s == nil {
			continue
		}
		assertWrongOpeningRejected(t, a, []*big.Int{big.NewInt(0), s})
		return
	}
	t.Fatal("no suitable slope found")
}

// assertWrongOpeningRejected checks that the assignment is rejected both
// with the default hints and with the scripted slope hint.
func assertWrongOpeningRejected(t *testing.T, a *twoPointsCircuit, script []*big.Int) {
	t.Helper()
	if err := test.IsSolved(&twoPointsCircuit{}, a, ecc.BN254.ScalarField()); err == nil {
		t.Errorf("wrong opening accepted with the default hints")
	}
	h := &scriptedSlope{script: script}
	err := test.IsSolved(&twoPointsCircuit{}, a, ecc.BN254.ScalarField(),
		test.WithReplacementHint(slopeHintID(t), h.hint))
	if err == nil {
		t.Errorf("wrong opening accepted with the scripted slope hint (%d free slopes used)", h.freeCount())
	}
}

// --- folding challenge -------------------------------------------------------

// foldingChallengeCircuit recomputes λ₁ as FoldProofsMultiPoint does and
// passes it to recordChallengeHint.
type foldingChallengeCircuit struct{ twoPointsCircuit }

func recordChallengeHint(_ *big.Int, _, out []*big.Int) error {
	out[0].SetUint64(0)
	return nil
}

func (c *foldingChallengeCircuit) Define(api frontend.API) error {
	v, err := NewVerifier[emulated.BN254Fr, sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](api)
	if err != nil {
		return err
	}
	var fr emulated.BN254Fr
	h, err := recursion.NewHash(api, fr.Modulus(), true)
	if err != nil {
		return err
	}
	for i := range c.Digests {
		h.Write(v.curve.MarshalG1(c.Digests[i].G1El)...)
		h.Write(v.curve.MarshalG1(c.Proofs[i].Quotient)...)
		h.Write(v.curve.MarshalScalar(c.Proofs[i].ClaimedValue)...)
		h.Write(v.curve.MarshalScalar(c.Points[i])...)
	}
	_, err = api.Compiler().NewHint(recordChallengeHint, 1, h.Sum())
	return err
}

func foldingChallenge(t *testing.T, a *twoPointsCircuit) fr_bn254.Element {
	t.Helper()
	var recorded *big.Int
	capture := func(_ *big.Int, in, out []*big.Int) error {
		recorded = new(big.Int).Set(in[0])
		out[0].SetUint64(0)
		return nil
	}
	if err := test.IsSolved(&foldingChallengeCircuit{}, &foldingChallengeCircuit{*a}, ecc.BN254.ScalarField(),
		test.WithReplacementHint(solver.GetHintID(recordChallengeHint), capture)); err != nil {
		t.Fatal(err)
	}
	var l fr_bn254.Element
	l.SetBigInt(recorded)
	return l
}

// --- scripted slope hint -----------------------------------------------------

func slopeHintID(t *testing.T) solver.HintID {
	t.Helper()
	for _, h := range sw_emulated.GetHints() {
		if solver.GetHintName(h) == "github.com/consensys/gnark/std/algebra/emulated/sw_emulated.ratioHint" {
			return solver.GetHintID(h)
		}
	}
	t.Fatal("ratioHint not found")
	return 0
}

// scriptedSlope computes num/den like the default slope hint, except that the
// k-th call with num ≡ den ≡ 0 (slope not constrained) returns script[k].
type scriptedSlope struct {
	mu     sync.Mutex
	script []*big.Int
	free   int
}

func (s *scriptedSlope) freeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.free
}

func (s *scriptedSlope) hint(_ *big.Int, in, out []*big.Int) error {
	return emulated.UnwrapHint(in, out, func(p *big.Int, ein, eout []*big.Int) error {
		num := new(big.Int).Mod(ein[0], p)
		den := new(big.Int).Mod(ein[1], p)
		if den.Sign() != 0 {
			eout[0].Mul(num, den.ModInverse(den, p)).Mod(eout[0], p)
			return nil
		}
		eout[0].SetUint64(0)
		if num.Sign() == 0 {
			s.mu.Lock()
			if s.free < len(s.script) {
				eout[0].Set(s.script[s.free])
			}
			s.free++
			s.mu.Unlock()
		}
		return nil
	})
}

// --- slopes (BN254 base field) ---------------------------------------

func frRand(rng *mrand.Rand) fr_bn254.Element {
	var e fr_bn254.Element
	e.SetBigInt(new(big.Int).Rand(rng, fr_bn254.Modulus()))
	return e
}

// zeroCommitmentSlope returns u such that (u², −u³) + T, computed with the
// chord formula, is (x, 0) with x ≠ 0, or nil if there is none.
func zeroCommitmentSlope(T *bn254.G1Affine, rng *mrand.Rand) *big.Int {
	tx, ty := T.X.BigInt(new(big.Int)), T.Y.BigInt(new(big.Int))
	u2, u3 := fpPoly{nil, nil, one()}, fpPoly{nil, nil, nil, one()}
	n := u3.add(fpPoly{ty})                                                                    // T.y − D.y
	d := fpPoly{tx}.sub(u2)                                                                    // T.x − D.x
	d2 := d.mul(d)                                                                             //
	x := n.mul(n).sub(u2.add(fpPoly{tx}).mul(d2))                                              // (D+T).x · d²
	y := n.mul(d2).mul(u2.add(u2).add(fpPoly{tx})).sub(n.mul(n).mul(n)).add(u3.mul(d2).mul(d)) // (D+T).y · d³
	for _, u := range y.roots(rng) {
		if d.eval(u).Sign() != 0 && x.eval(u).Sign() != 0 {
			return u
		}
	}
	return nil
}

// constantCommitmentSlope returns s such that P + P computed with slope s is
// (x, 0) with x ≠ 0, or nil if there is none.
func constantCommitmentSlope(P *bn254.G1Affine, rng *mrand.Rand) *big.Int {
	px, py := P.X.BigInt(new(big.Int)), P.Y.BigInt(new(big.Int))
	// R.y = −s³ + 3Px·s − Py = 0
	ry := fpPoly{py, new(big.Int).Mul(big.NewInt(-3), px), nil, one()}
	for _, s := range ry.roots(rng) {
		rx := new(big.Int).Sub(new(big.Int).Mul(s, s), new(big.Int).Lsh(px, 1))
		if rx.Mod(rx, fp_bn254.Modulus()).Sign() != 0 {
			return s
		}
	}
	return nil
}

// fpPoly is a polynomial over the BN254 base field, low degree first. nil
// coefficients are zero.
type fpPoly []*big.Int

func one() *big.Int { return big.NewInt(1) }

func (a fpPoly) coef(i int) *big.Int {
	if i < len(a) && a[i] != nil {
		return a[i]
	}
	return new(big.Int)
}

func (a fpPoly) norm() fpPoly {
	r := make(fpPoly, len(a))
	for i := range a {
		r[i] = new(big.Int).Mod(a.coef(i), fp_bn254.Modulus())
	}
	for len(r) > 0 && r[len(r)-1].Sign() == 0 {
		r = r[:len(r)-1]
	}
	return r
}

func (a fpPoly) add(b fpPoly) fpPoly {
	r := make(fpPoly, max(len(a), len(b)))
	for i := range r {
		r[i] = new(big.Int).Add(a.coef(i), b.coef(i))
	}
	return r.norm()
}

func (a fpPoly) sub(b fpPoly) fpPoly {
	r := make(fpPoly, max(len(a), len(b)))
	for i := range r {
		r[i] = new(big.Int).Sub(a.coef(i), b.coef(i))
	}
	return r.norm()
}

func (a fpPoly) mul(b fpPoly) fpPoly {
	a, b = a.norm(), b.norm()
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	r := make(fpPoly, len(a)+len(b)-1)
	for i := range r {
		r[i] = new(big.Int)
	}
	for i := range a {
		for j := range b {
			r[i+j].Add(r[i+j], new(big.Int).Mul(a[i], b[j]))
		}
	}
	return r.norm()
}

func (a fpPoly) eval(x *big.Int) *big.Int {
	r := new(big.Int)
	for i := len(a) - 1; i >= 0; i-- {
		r.Mul(r, x).Add(r, a.coef(i)).Mod(r, fp_bn254.Modulus())
	}
	return r
}

// mod returns a mod b, for b ≠ 0.
func (a fpPoly) mod(b fpPoly) fpPoly {
	p := fp_bn254.Modulus()
	a, b = a.norm(), b.norm()
	inv := new(big.Int).ModInverse(b[len(b)-1], p)
	for len(a) >= len(b) {
		c := new(big.Int).Mul(a[len(a)-1], inv)
		shift := len(a) - len(b)
		for j := range b {
			a[shift+j].Sub(a[shift+j], new(big.Int).Mul(c, b[j]))
		}
		a = a.norm()
	}
	return a
}

func (a fpPoly) div(b fpPoly) fpPoly {
	p := fp_bn254.Modulus()
	a, b = a.norm(), b.norm()
	if len(a) < len(b) {
		return nil
	}
	q := make(fpPoly, len(a)-len(b)+1)
	inv := new(big.Int).ModInverse(b[len(b)-1], p)
	for len(a) >= len(b) {
		c := new(big.Int).Mul(a[len(a)-1], inv)
		c.Mod(c, p)
		shift := len(a) - len(b)
		q[shift] = c
		for j := range b {
			a[shift+j].Sub(a[shift+j], new(big.Int).Mul(c, b[j]))
		}
		a = a.norm()
	}
	return q.norm()
}

func (a fpPoly) gcd(b fpPoly) fpPoly {
	a, b = a.norm(), b.norm()
	for len(b) > 0 {
		a, b = b, a.mod(b)
	}
	return a
}

func (a fpPoly) powMod(e *big.Int, m fpPoly) fpPoly {
	r := fpPoly{one()}
	for i := e.BitLen() - 1; i >= 0; i-- {
		r = r.mul(r).mod(m)
		if e.Bit(i) == 1 {
			r = r.mul(a).mod(m)
		}
	}
	return r
}

// roots returns the distinct roots of a in the BN254 base field
// (Cantor-Zassenhaus).
func (a fpPoly) roots(rng *mrand.Rand) []*big.Int {
	p := fp_bn254.Modulus()
	a = a.norm()
	if len(a) < 2 {
		return nil
	}
	x := fpPoly{nil, one()}
	g := a.gcd(x.powMod(p, a).sub(x)) // product of the linear factors
	half := new(big.Int).Rsh(p, 1)
	var split func(g fpPoly) []*big.Int
	split = func(g fpPoly) []*big.Int {
		switch len(g) {
		case 0, 1:
			return nil
		case 2:
			r := new(big.Int).ModInverse(g[1], p)
			return []*big.Int{r.Mul(r, g[0]).Neg(r).Mod(r, p)}
		}
		for {
			b := fpPoly{new(big.Int).Rand(rng, p), one()}
			d := g.gcd(b.powMod(half, g).sub(fpPoly{one()}))
			if len(d) > 1 && len(d) < len(g) {
				return append(split(d), split(g.div(d))...)
			}
		}
	}
	return split(g)
}

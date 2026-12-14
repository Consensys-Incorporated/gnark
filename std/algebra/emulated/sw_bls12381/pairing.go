package sw_bls12381

import (
	"errors"
	"fmt"
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/internal/kvstore"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
)

type Pairing struct {
	api frontend.API
	*fields_bls12381.Ext12
	*fields_bls12381.Ext2
	curveF *emulated.Field[BaseField]
	curve  *sw_emulated.Curve[BaseField, ScalarField]
	g2     *G2
	g1     *G1

	// computedLines caches line evaluations computed in-circuit, keyed by the
	// G2 input they were computed from. Scoped to this Pairing instance, and
	// hence to one builder.
	computedLines map[*G2Affine]*lineEvaluations
}

type baseEl = emulated.Element[BaseField]
type GTEl = fields_bls12381.E12

func NewGTEl(a bls12381.GT) GTEl {

	var c0, c1, c2, c3, c4, c5 fp.Element
	c0.Sub(&a.C0.B0.A0, &a.C0.B0.A1)
	c1.Sub(&a.C1.B0.A0, &a.C1.B0.A1)
	c2.Sub(&a.C0.B1.A0, &a.C0.B1.A1)
	c3.Sub(&a.C1.B1.A0, &a.C1.B1.A1)
	c4.Sub(&a.C0.B2.A0, &a.C0.B2.A1)
	c5.Sub(&a.C1.B2.A0, &a.C1.B2.A1)

	return GTEl{
		A0:  emulated.ValueOf[BaseField](c0),
		A1:  emulated.ValueOf[BaseField](c1),
		A2:  emulated.ValueOf[BaseField](c2),
		A3:  emulated.ValueOf[BaseField](c3),
		A4:  emulated.ValueOf[BaseField](c4),
		A5:  emulated.ValueOf[BaseField](c5),
		A6:  emulated.ValueOf[BaseField](a.C0.B0.A1),
		A7:  emulated.ValueOf[BaseField](a.C1.B0.A1),
		A8:  emulated.ValueOf[BaseField](a.C0.B1.A1),
		A9:  emulated.ValueOf[BaseField](a.C1.B1.A1),
		A10: emulated.ValueOf[BaseField](a.C0.B2.A1),
		A11: emulated.ValueOf[BaseField](a.C1.B2.A1),
	}
}

// pairingCtxKey is the [kvstore] key under which the per-builder [Pairing]
// instance is memoised.
type pairingCtxKey struct{}

// NewPairing returns a [Pairing] instance for the given builder.
//
// The instance is cached per builder (like [emulated.NewField]), so that two
// gadgets calling NewPairing share the in-circuit line-evaluation cache and a
// G2 point paired by both of them has its lines computed only once.
func NewPairing(api frontend.API) (*Pairing, error) {
	if storer, ok := api.Compiler().(kvstore.Store); ok {
		if pr, ok := storer.GetKeyValue(pairingCtxKey{}).(*Pairing); ok && pr != nil {
			return pr, nil
		}
	}
	ba, err := emulated.NewField[BaseField](api)
	if err != nil {
		return nil, fmt.Errorf("new base api: %w", err)
	}
	curve, err := sw_emulated.New[BaseField, ScalarField](api, sw_emulated.GetBLS12381Params())
	if err != nil {
		return nil, fmt.Errorf("new curve: %w", err)
	}
	g1, err := NewG1(api)
	if err != nil {
		return nil, fmt.Errorf("new G1 struct: %w", err)
	}
	g2, err := NewG2(api)
	if err != nil {
		return nil, fmt.Errorf("new G2 struct: %w", err)
	}
	pr := &Pairing{
		api:    api,
		Ext12:  fields_bls12381.NewExt12(api),
		Ext2:   fields_bls12381.NewExt2(api),
		curveF: ba,
		curve:  curve,
		g1:     g1,
		g2:     g2,
	}
	if storer, ok := api.Compiler().(kvstore.Store); ok {
		storer.SetKeyValue(pairingCtxKey{}, pr)
	}
	return pr, nil
}

// Pair calculates the reduced pairing for a set of points
//
//	∏ᵢ e(Pᵢ, Qᵢ).
//
// When Qᵢ does not carry precomputed lines (Qᵢ.Lines == nil), the lines are
// computed in-circuit and Qᵢ is asserted to be on the curve and in the
// correct subgroup. When Qᵢ carries precomputed lines, they are used directly
// and Qᵢ.P is never read: nothing constrains the lines to correspond to it,
// so they must be compile-time constants and witness-supplied lines are
// rejected with [ErrNonConstantLines].
//
// This function does not check Pᵢ. See AssertIsOnG1.
//
// The in-circuit line computation is memoised per Pairing instance and keyed
// by the Qᵢ pointer, so the Qᵢ must not be modified after the call.
func (pr *Pairing) Pair(P []*G1Affine, Q []*G2Affine) (*GTEl, error) {
	res, err := pr.MillerLoop(P, Q)
	if err != nil {
		return nil, fmt.Errorf("miller loop: %w", err)
	}
	res = pr.FinalExponentiation(res)
	return res, nil
}

// PairingCheck calculates the reduced pairing for a set of points and asserts if the result is One
// ∏ᵢ e(Pᵢ, Qᵢ) =? 1
//
// When the lines are computed in-circuit (Qᵢ.Lines == nil), Qᵢ is asserted to
// be on the curve and in the correct subgroup. When Qᵢ carries precomputed
// lines they must be compile-time constants ([ErrNonConstantLines]) and no
// in-circuit point check is performed: the non-residue witness hint takes the
// coordinates of Qᵢ.P as input but generates no constraints, so it does not
// bind the lines to Qᵢ.P.
//
// This function doesn't check that the Pᵢ are in the correct subgroup.
//
// The in-circuit line computation is memoised per Pairing instance and keyed
// by the Qᵢ pointer, so the Qᵢ must not be modified after the call.
func (pr *Pairing) PairingCheck(P []*G1Affine, Q []*G2Affine) error {
	// check input size match
	nP := len(P)
	nQ := len(Q)
	if nP == 0 || nP != nQ {
		return errors.New("invalid inputs sizes")
	}
	// hint the non-residue witness
	inputs := make([]*baseEl, 0, 2*nP+4*nQ)
	for _, p := range P {
		inputs = append(inputs, &p.X, &p.Y)
	}
	for _, q := range Q {
		inputs = append(inputs, &q.P.X.A0, &q.P.X.A1, &q.P.Y.A0, &q.P.Y.A1)
	}
	hint, err := pr.curveF.NewHint(pairingCheckHint, 18, inputs...)
	if err != nil {
		// err is non-nil only for invalid number of inputs
		panic(err)
	}

	residueWitnessInv := pr.FromTower([12]*baseEl{hint[0], hint[1], hint[2], hint[3], hint[4], hint[5], hint[6], hint[7], hint[8], hint[9], hint[10], hint[11]})
	// constrain cubicNonResiduePower to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - a001
	//     A1  =  0
	//     A2  =  a010 - a011
	//     A3  =  0
	//     A4  =  a020 - a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	scalingFactor := GTEl{
		A0:  *pr.curveF.Sub(hint[12], hint[13]),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(hint[14], hint[15]),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(hint[16], hint[17]),
		A5:  *pr.curveF.Zero(),
		A6:  *hint[13],
		A7:  *pr.curveF.Zero(),
		A8:  *hint[15],
		A9:  *pr.curveF.Zero(),
		A10: *hint[17],
		A11: *pr.curveF.Zero(),
	}

	lines, err := pr.prepareLines(Q)
	if err != nil {
		return err
	}

	res, err := pr.millerLoopLines(P, lines, residueWitnessInv, false)
	if err != nil {
		return fmt.Errorf("miller loop: %w", err)
	}
	res = pr.Ext12.Conjugate(res)

	// Check that: MillerLoop(P,Q) * scalingFactor * residueWitnessInv^(p-x₀) == 1
	// where u=-0xd201000000010000 is the BLS12-381 seed, and residueWitness,
	// scalingFactor from the hint.
	// Note that res is already MillerLoop(P,Q) * residueWitnessInv^{-x₀} since
	// we initialized the Miller loop accumulator with residueWitnessInv.
	// So we only need to check that:
	// 		res * scalingFactor * residueWitnessInv^p == 1
	res = pr.Ext12.Mul(res, &scalingFactor)
	t0 := pr.Frobenius(residueWitnessInv)
	res = pr.Ext12.Mul(res, t0)

	pr.AssertIsEqual(res, pr.Ext12.One())
	return nil
}

func (pr *Pairing) IsEqual(x, y *GTEl) frontend.Variable {
	return pr.Ext12.IsEqual(x, y)
}

func (pr *Pairing) AssertIsEqual(x, y *GTEl) {
	pr.Ext12.AssertIsEqual(x, y)
}

// MuxG2 performs a lookup from the G2 inputs and returns inputs[sel]. It is
// most efficient for power of two lengths of the inputs, but works for any
// number of inputs.
//
// All the inputs must either carry precomputed lines (G2Affine.Lines) or none
// of them. When they do, the lines are muxed alongside the coordinates and the
// result remembers the candidates: the pairing methods accept it only when
// every candidate's lines are compile-time constants, since the selector is
// what binds the selected lines to the selected point. See
// [ErrNonConstantLines].
func (pr *Pairing) MuxG2(sel frontend.Variable, inputs ...*G2Affine) *G2Affine {
	if len(inputs) == 0 {
		return nil
	}
	if len(inputs) == 1 {
		pr.api.AssertIsEqual(sel, 0)
		return inputs[0]
	}
	for i := 1; i < len(inputs); i++ {
		if (inputs[0].Lines == nil) != (inputs[i].Lines == nil) {
			panic("muxing points with and without precomputed lines")
		}
	}
	var ret G2Affine
	XA0 := make([]*emulated.Element[BaseField], len(inputs))
	XA1 := make([]*emulated.Element[BaseField], len(inputs))
	YA0 := make([]*emulated.Element[BaseField], len(inputs))
	YA1 := make([]*emulated.Element[BaseField], len(inputs))
	for i := range inputs {
		XA0[i] = &inputs[i].P.X.A0
		XA1[i] = &inputs[i].P.X.A1
		YA0[i] = &inputs[i].P.Y.A0
		YA1[i] = &inputs[i].P.Y.A1
	}
	ret.P.X.A0 = *pr.curveF.Mux(sel, XA0...)
	ret.P.X.A1 = *pr.curveF.Mux(sel, XA1...)
	ret.P.Y.A0 = *pr.curveF.Mux(sel, YA0...)
	ret.P.Y.A1 = *pr.curveF.Mux(sel, YA1...)

	if inputs[0].Lines == nil {
		return &ret
	}

	// The muxed lines below are wires rather than constants. Record the
	// candidate line sets so that prepareLines can require each of them to be
	// a compile-time constant: the selector drives the coordinates and the
	// lines together, so a mux over consistent constant pairs stays
	// consistent.
	ret.muxedFrom = make([]*lineEvaluations, len(inputs))
	for i := range inputs {
		ret.muxedFrom[i] = inputs[i].Lines
	}

	// switch precomputed lines
	ret.Lines = new(lineEvaluations)
	for j := range inputs[0].Lines[0] {
		lineR0A0 := make([]*emulated.Element[BaseField], len(inputs))
		lineR0A1 := make([]*emulated.Element[BaseField], len(inputs))
		lineR1A0 := make([]*emulated.Element[BaseField], len(inputs))
		lineR1A1 := make([]*emulated.Element[BaseField], len(inputs))
		for k := 0; k < 2; k++ {
			for i := range inputs {
				lineR0A0[i] = &inputs[i].Lines[k][j].R0.A0
				lineR0A1[i] = &inputs[i].Lines[k][j].R0.A1
				lineR1A0[i] = &inputs[i].Lines[k][j].R1.A0
				lineR1A1[i] = &inputs[i].Lines[k][j].R1.A1
			}
			le := &lineEvaluation{
				R0: fields_bls12381.E2{
					A0: *pr.curveF.Mux(sel, lineR0A0...),
					A1: *pr.curveF.Mux(sel, lineR0A1...),
				},
				R1: fields_bls12381.E2{
					A0: *pr.curveF.Mux(sel, lineR1A0...),
					A1: *pr.curveF.Mux(sel, lineR1A1...),
				},
			}
			ret.Lines[k][j] = le
		}
	}

	return &ret
}

func (pr *Pairing) MuxGt(sel frontend.Variable, inputs ...*GTEl) *GTEl {
	if len(inputs) == 0 {
		return nil
	}
	if len(inputs) == 1 {
		pr.api.AssertIsEqual(sel, 0)
		return inputs[0]
	}
	var ret GTEl
	A0s := make([]*emulated.Element[BaseField], len(inputs))
	A1s := make([]*emulated.Element[BaseField], len(inputs))
	A2s := make([]*emulated.Element[BaseField], len(inputs))
	A3s := make([]*emulated.Element[BaseField], len(inputs))
	A4s := make([]*emulated.Element[BaseField], len(inputs))
	A5s := make([]*emulated.Element[BaseField], len(inputs))
	A6s := make([]*emulated.Element[BaseField], len(inputs))
	A7s := make([]*emulated.Element[BaseField], len(inputs))
	A8s := make([]*emulated.Element[BaseField], len(inputs))
	A9s := make([]*emulated.Element[BaseField], len(inputs))
	A10s := make([]*emulated.Element[BaseField], len(inputs))
	A11s := make([]*emulated.Element[BaseField], len(inputs))
	for i := range inputs {
		A0s[i] = &inputs[i].A0
		A1s[i] = &inputs[i].A1
		A2s[i] = &inputs[i].A2
		A3s[i] = &inputs[i].A3
		A4s[i] = &inputs[i].A4
		A5s[i] = &inputs[i].A5
		A6s[i] = &inputs[i].A6
		A7s[i] = &inputs[i].A7
		A8s[i] = &inputs[i].A8
		A9s[i] = &inputs[i].A9
		A10s[i] = &inputs[i].A10
		A11s[i] = &inputs[i].A11
	}
	ret.A0 = *pr.curveF.Mux(sel, A0s...)
	ret.A1 = *pr.curveF.Mux(sel, A1s...)
	ret.A2 = *pr.curveF.Mux(sel, A2s...)
	ret.A3 = *pr.curveF.Mux(sel, A3s...)
	ret.A4 = *pr.curveF.Mux(sel, A4s...)
	ret.A5 = *pr.curveF.Mux(sel, A5s...)
	ret.A6 = *pr.curveF.Mux(sel, A6s...)
	ret.A7 = *pr.curveF.Mux(sel, A7s...)
	ret.A8 = *pr.curveF.Mux(sel, A8s...)
	ret.A9 = *pr.curveF.Mux(sel, A9s...)
	ret.A10 = *pr.curveF.Mux(sel, A10s...)
	ret.A11 = *pr.curveF.Mux(sel, A11s...)
	return &ret
}

// IsOnCurve returns a boolean indicating if the G1 point is in the curve.
func (pr *Pairing) IsOnCurve(P *G1Affine) frontend.Variable {
	left, right, _, _ := pr.g1.computeCurveEquation(P)
	diff := pr.curveF.Sub(left, right)
	return pr.curveF.IsZero(diff)
}

func (pr *Pairing) AssertIsOnG1(P *G1Affine) {
	pr.g1.AssertIsOnG1(P)
}

// IsOnG1 returns a boolean indicating if the G1 point is on the curve and in
// the prime subgroup. The point at infinity, encoded (0,0), is in G1.
func (pr *Pairing) IsOnG1(P *G1Affine) frontend.Variable {
	// To check that a point P is on G1, we need to check it is of prime order r.
	// This means that we need to check:
	//   [r]P == 0
	// Instead of computing a big scalar multiplication, we check the equivalent condition:
	//   P + [x^2]ϕ(P) == 0
	// where ϕ is the endomorphism of G1, and x is the seed of the curve.
	// The last equation is equivalent of checking that:
	//   P = -[x^2]ϕ(P)

	// 1 - is P on curve. (0,0) is considered on the curve.
	left, right, isXZero, isInfinity := pr.g1.computeCurveEquation(P)
	isOnCurve := pr.curveF.IsZero(pr.curveF.Sub(left, right))
	// 2 - Check P has the right subgroup order.
	//
	// scalarMulBySeedSquare uses incomplete affine formulas. On E(Fp): y² = x³ + 4,
	// 3 ∥ h₁ and -16 is a cubic non-residue in Fp, so the rational 3-torsion is
	// E(Fp)[3] = {O, (0, 2), (0, -2)} — every curve point with X = 0. Both (0,0)
	// and (0, ±2) have X = 0, and every remaining finite on-curve point has an
	// order with a prime factor dividing r·(h₁/3). Because every denominator
	// multiple in scalarMulBySeedSquare is coprime to r·(h₁/3) (and ϕ is an
	// order-preserving automorphism), no finite on-curve point with X ≠ 0 can
	// ever divide by zero.
	//
	// For off-curve points, (0,0), and (0, ±2), the membership bit is already
	// fixed (0, 1, and 0 respectively), so we run the chain on the G1 generator
	// (which has X ≠ 0 and returns isInSubgroup = 1). Since useP and isInfinity
	// are mutually exclusive (isInfinity = 1 implies isXZero = 1 and isOnCurve = 1),
	// useP + isInfinity is 1 iff P is (0,0) or a finite on-curve point with X ≠ 0.
	useP := pr.api.And(isOnCurve, pr.api.Sub(1, isXZero))
	P = pr.curve.Select(useP, P, pr.curve.Generator())
	// [x²]ϕ(P)
	phiP := pr.g1.phi(P)
	_P := pr.g1.scalarMulBySeedSquare(phiP)
	_P = pr.curve.Neg(_P)
	// [r]P == 0 <==>  P = -[x²]ϕ(P)
	isInSubgroup := pr.g1.IsEqual(_P, P)
	return pr.api.And(pr.api.Add(useP, isInfinity), isInSubgroup)
}

func (pr *Pairing) AssertIsOnTwist(Q *G2Affine) {
	pr.g2.AssertIsOnTwist(Q)
}

// IsOnTwist returns a boolean indicating if the G2 point is in the twist.
func (pr *Pairing) IsOnTwist(Q *G2Affine) frontend.Variable {
	left, right := pr.g2.computeTwistEquation(Q)
	diff := pr.Ext2.Sub(left, right)
	return pr.Ext2.IsZero(diff)
}

func (pr *Pairing) AssertIsOnG2(Q *G2Affine) {
	pr.g2.AssertIsOnG2(Q)
}

// IsOnG2 returns a boolean indicating if the G2 point is on the curve and in
// the prime subgroup. The point at infinity, encoded (0,0), is in G2.
func (pr *Pairing) IsOnG2(Q *G2Affine) frontend.Variable {
	// 1 - is Q on curve. (0,0) is considered on the twist.
	isOnCurve := pr.IsOnTwist(Q)
	// 2 - is Q in the subgroup
	//
	// The subgroup check uses incomplete affine formulas. On (0,0) a slope is
	// 0/0, and on an off-twist point with y = 0 the first doubling divides a
	// nonzero value by 0. In both cases the result is
	// already determined by step 1, so we run the check on the G2 generator
	// instead. Every multiple of the generator computed in the chain is a
	// distinct non-zero point (the scalars are far below r), so every
	// denominator is non-zero, every slope is uniquely determined and the
	// substituted check returns 1. Hence the output is 1 for (0,0), 0 for an
	// off-twist point, and the subgroup check of Q for a finite on-twist Q.
	isInfinity := pr.api.And(pr.Ext2.IsZero(&Q.P.X), pr.Ext2.IsZero(&Q.P.Y))
	useQ := pr.api.And(isOnCurve, pr.api.Sub(1, isInfinity))
	Q = pr.g2.Select(useQ, Q, &G2Affine{P: *pr.g2.g2Gen})
	xQ := pr.g2.scalarMulBySeed(Q)
	psiQ := pr.g2.psi(Q)
	isInSubgroup := pr.g2.IsEqual(xQ, psiQ)
	return pr.api.And(isOnCurve, isInSubgroup)
}

// loopCounter = seed in binary
//
//	seed=-15132376222941642752
var loopCounter = [64]int8{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
	0, 0, 1, 0, 0, 1, 0, 1, 1,
}

// MillerLoop computes the multi-Miller loop
//
//	∏ᵢ { fᵢ_{u,Q}(P) }
//
// When Qᵢ does not carry precomputed lines (Qᵢ.Lines == nil), the lines are
// computed in-circuit and Qᵢ is asserted to be on the curve and in the
// correct subgroup. When Qᵢ carries precomputed lines, they are used directly
// and Qᵢ.P is never read: nothing constrains the lines to correspond to it,
// so they must be compile-time constants and witness-supplied lines are
// rejected with [ErrNonConstantLines].
//
// This function does not check Pᵢ. See AssertIsOnG1.
//
// The in-circuit line computation is memoised per Pairing instance and keyed
// by the Qᵢ pointer, so the Qᵢ must not be modified after the call.
func (pr *Pairing) MillerLoop(P []*G1Affine, Q []*G2Affine) (*GTEl, error) {

	// check input size match
	n := len(P)
	if n == 0 || n != len(Q) {
		return nil, errors.New("invalid inputs sizes")
	}
	lines, err := pr.prepareLines(Q)
	if err != nil {
		return nil, err
	}
	return pr.millerLoopLines(P, lines, nil, true)

}

// ErrNonConstantLines is returned by the pairing methods when a G2 input
// carries precomputed line evaluations (G2Affine.Lines) that are not
// compile-time constants.
//
// Precomputed lines encode the whole Miller ladder of the point and are
// consumed directly by the Miller loop; nothing in the constraint system ties
// them back to G2Affine.P, and verifying that they do would cost as much as
// recomputing them. Caller-supplied lines are therefore only safe when the
// circuit author fixes them at compile time (a hardcoded verifying key or
// SRS, e.g. a field tagged `gnark:"-"` or a [NewG2AffineFixed] value built
// inside Define). Lines coming from the witness are under the prover's
// control and are rejected.
//
// To pair a prover-supplied G2 point, assign it with [NewG2Affine] (no
// lines) so that the lines are computed in-circuit from the constrained
// coordinates, which also asserts the point is on the twist and in G2.
//
// Constant lines remain the circuit author's responsibility: nothing checks
// that they belong to the Qᵢ.P they are attached to. If they do not -- say a
// [NewG2AffineFixed] built for one point is paired against the P of another --
// Qᵢ.P is silently ignored and the pairing is computed for whichever point the
// lines came from. That is not a prover attack (both are fixed at compile
// time), but it is the one trust assumption that is left.
var ErrNonConstantLines = errors.New("precomputed G2 line evaluations are not compile-time constants; use NewG2Affine so that the lines are computed in-circuit")

// tracksConstants reports whether the builder can identify compile-time
// constants at all. The test engine deliberately answers "not a constant" for
// every value so that circuits cannot take constant-folding shortcuts; there
// we cannot tell a trusted precomputation from a prover-supplied one and fall
// back to recomputing the lines in-circuit, which is always sound.
func (pr *Pairing) tracksConstants() bool {
	_, ok := pr.api.Compiler().ConstantValue(0)
	return ok
}

// assertSuppliedLines returns [ErrNonConstantLines] unless the lines carried
// by Q are trusted.
//
// Lines set directly on Q must be compile-time constants. Lines produced by
// [Pairing.MuxG2] are wires, but the mux binds them to the muxed coordinates
// through a single selector, so it is enough that every candidate the mux
// chose between was itself a constant set.
func (pr *Pairing) assertSuppliedLines(Q *G2Affine) error {
	if Q.muxedFrom != nil {
		for i, candidate := range Q.muxedFrom {
			if candidate == nil {
				return fmt.Errorf("mux candidate %d: %w", i, ErrNonConstantLines)
			}
			if err := pr.assertConstantLines(candidate); err != nil {
				return fmt.Errorf("mux candidate %d: %w", i, err)
			}
		}
		return nil
	}
	return pr.assertConstantLines(Q.Lines)
}

// assertConstantLines returns [ErrNonConstantLines] unless every coordinate
// of every supplied line evaluation is a compile-time constant.
//
// An [emulated.Element] that was never initialised (no limbs and no witness
// value) recomposes to the constant zero, so an all-zero set of lines -- e.g.
// a [NewG2AffineFixedPlaceholder] value built inside Define instead of being
// used as a circuit field -- would pass a purely per-coordinate test. Real
// precomputations always have at least one non-zero coordinate, so such a set
// is rejected as well.
func (pr *Pairing) assertConstantLines(lines *lineEvaluations) error {
	var nonZero bool
	for i := range lines {
		for j := range lines[i] {
			l := lines[i][j]
			if l == nil {
				// not every slot of the ladder carries a line
				continue
			}
			for _, e := range [...]*baseEl{&l.R0.A0, &l.R0.A1, &l.R1.A0, &l.R1.A1} {
				c, ok := pr.curveF.ConstantValue(e)
				if !ok {
					return ErrNonConstantLines
				}
				nonZero = nonZero || c.Sign() != 0
			}
		}
	}
	if !nonZero {
		return ErrNonConstantLines
	}
	return nil
}

// prepareLines returns the line evaluations to feed to the Miller loop for
// every Qi. When Qi carries no lines they are computed in-circuit (which also
// asserts Qi.P is on the twist and in G2); when it does, they must be
// compile-time constants, see [ErrNonConstantLines].
func (pr *Pairing) prepareLines(Q []*G2Affine) ([]lineEvaluations, error) {
	tracksConstants := pr.tracksConstants()
	lines := make([]lineEvaluations, len(Q))
	for i := range Q {
		if Q[i].Lines != nil && tracksConstants {
			if err := pr.assertSuppliedLines(Q[i]); err != nil {
				return nil, fmt.Errorf("G2 input %d: %w", i, err)
			}
			lines[i] = *Q[i].Lines
			continue
		}
		// Cache the in-circuit computation per Pairing instance rather than
		// writing it back into Q[i].Lines: the computed lines hold wires of
		// the current builder, and caching them on the caller's circuit
		// struct would leak them into a later compilation of the same
		// circuit value.
		if cached, ok := pr.computedLines[Q[i]]; ok {
			lines[i] = *cached
			continue
		}
		Qlines := pr.computeLines(&Q[i].P)
		if pr.computedLines == nil {
			pr.computedLines = make(map[*G2Affine]*lineEvaluations)
		}
		pr.computedLines[Q[i]] = &Qlines
		lines[i] = Qlines
	}
	return lines, nil
}

// millerLoopLines computes the multi-Miller loop from points in G1 and precomputed lines in G2
func (pr *Pairing) millerLoopLines(P []*G1Affine, lines []lineEvaluations, init *GTEl, first bool) (*GTEl, error) {

	// check input size match
	n := len(P)
	if n == 0 || n != len(lines) {
		return nil, errors.New("invalid inputs sizes")
	}

	// precomputations
	yInv := make([]*baseEl, n)
	xNegOverY := make([]*baseEl, n)

	for k := 0; k < n; k++ {
		// If we have point at infinity, we set yInv[k] to 0 manually to avoid
		// undefined inversion of 0.
		//
		// SECURITY: y == 0 encodes infinity, so any (x, 0), on the curve or
		// not, contributes 1. Callers must AssertIsOnG1 prover-supplied points.
		isYZero := pr.curveF.IsZero(&P[k].Y)
		y := pr.curveF.Select(isYZero, pr.curveF.One(), &P[k].Y)
		yInv[k] = pr.curveF.Select(isYZero, pr.curveF.Zero(), pr.curveF.Inverse(y))
		xNegOverY[k] = pr.curveF.MulMod(&P[k].X, yInv[k])
		xNegOverY[k] = pr.curveF.Neg(xNegOverY[k])
	}

	// Compute ∏ᵢ { fᵢ_{x₀,Q}(P) }
	res := pr.Ext12.One()

	if init != nil {
		res = init
	}

	j := len(loopCounter) - 2
	if first {
		// i = j, separately to avoid an E12 Square
		// (Square(res) = 1² = 1)
		// Batch lines within each pair using sparse×sparse optimization
		for k := 0; k < n; k++ {
			res = pr.Mul02368By02368ThenMul(res,
				pr.MulByElement(&lines[k][0][j].R1, yInv[k]),
				pr.MulByElement(&lines[k][0][j].R0, xNegOverY[k]),
				pr.MulByElement(&lines[k][1][j].R1, yInv[k]),
				pr.MulByElement(&lines[k][1][j].R0, xNegOverY[k]),
			)
		}
		j--
	}

	for i := j; i >= 0; i-- {
		// mutualize the square among n Miller loops
		// (∏ᵢfᵢ)²
		res = pr.Ext12.Square(res)

		if loopCounter[i] == 0 {
			// For 0-bit: batch lines 2-by-2 across pairs using sparse×sparse optimization
			k := 0
			for ; k+1 < n; k += 2 {
				// Batch lines[k] and lines[k+1] together
				res = pr.Mul02368By02368ThenMul(res,
					pr.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.MulByElement(&lines[k+1][0][i].R1, yInv[k+1]),
					pr.MulByElement(&lines[k+1][0][i].R0, xNegOverY[k+1]),
				)
			}
			// Handle odd remaining line
			if k < n {
				res = pr.MulBy02368(res,
					pr.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
				)
			}
		} else {
			if init != nil {
				// multiply by init when bit=1
				res = pr.Ext12.Mul(res, init)
			}
			// For 1-bit: batch the two lines within each pair, then batch pairs 2-by-2
			k := 0
			for ; k+1 < n; k += 2 {
				// First pair: lines[k][0] × lines[k][1]
				res = pr.Mul02368By02368ThenMul(res,
					pr.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.MulByElement(&lines[k][1][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][1][i].R0, xNegOverY[k]),
				)
				// Second pair: lines[k+1][0] × lines[k+1][1]
				res = pr.Mul02368By02368ThenMul(res,
					pr.MulByElement(&lines[k+1][0][i].R1, yInv[k+1]),
					pr.MulByElement(&lines[k+1][0][i].R0, xNegOverY[k+1]),
					pr.MulByElement(&lines[k+1][1][i].R1, yInv[k+1]),
					pr.MulByElement(&lines[k+1][1][i].R0, xNegOverY[k+1]),
				)
			}
			// Handle odd remaining pair
			if k < n {
				res = pr.Mul02368By02368ThenMul(res,
					pr.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.MulByElement(&lines[k][1][i].R1, yInv[k]),
					pr.MulByElement(&lines[k][1][i].R0, xNegOverY[k]),
				)
			}
		}
	}

	// negative x₀
	res = pr.Ext12.Conjugate(res)

	return res, nil
}

// FinalExponentiation computes the exponentiation (∏ᵢ zᵢ)ᵈ
// where d = (p¹²-1)/r = (p¹²-1)/Φ₁₂(p) ⋅ Φ₁₂(p)/r = (p⁶-1)(p²+1)(p⁴ - p² +1)/r
// we use instead d=s ⋅ (p⁶-1)(p²+1)(p⁴ - p² +1)/r
// where s is the cofactor 3 (Hayashida et al.)
func (pr *Pairing) FinalExponentiation(e *GTEl) *GTEl {
	z := pr.Copy(e)

	// Easy part
	// (p⁶-1)(p²+1)
	// t0 = conj(z)·z⁻¹. Using Inverse (which constrains z·z⁻¹ == 1) rather than
	// DivUnchecked rejects a witness GT equal to 0: a plain DivUnchecked(conj(0),
	// 0) only enforces q·0 == 0 and leaves the quotient free, letting a prover
	// prove FinalExponentiation(0) == 1.
	t0 := pr.Ext12.Conjugate(z)
	t0 = pr.Ext12.Mul(t0, pr.Ext12.Inverse(z))
	z = pr.Ext12.FrobeniusSquare(t0)
	z = pr.Ext12.Mul(z, t0)

	// Hard part (up to permutation)
	// Daiki Hayashida, Kenichiro Hayasaka and Tadanori Teruya
	// https://eprint.iacr.org/2020/875.pdf
	z = pr.finalExpHardPart(z)

	return z
}

// finalExpHardPart computes the hard part of the final exponentiation:
// (p⁴-p²+1)/r with cofactor 3
// Daiki Hayashida, Kenichiro Hayasaka and Tadanori Teruya
// https://eprint.iacr.org/2020/875.pdf
func (pr *Pairing) finalExpHardPart(z *GTEl) *GTEl {
	t0 := pr.Ext12.CyclotomicSquareGS(z)
	t1 := pr.Ext12.ExptHalfGS(t0)
	t2 := pr.Ext12.Conjugate(z)
	t1 = pr.Ext12.Mul(t1, t2)
	t2 = pr.Ext12.ExptGS(t1)
	t1 = pr.Ext12.Conjugate(t1)
	t1 = pr.Ext12.Mul(t1, t2)
	t2 = pr.Ext12.ExptGS(t1)
	t1 = pr.Ext12.Frobenius(t1)
	t1 = pr.Ext12.Mul(t1, t2)
	z = pr.Ext12.Mul(z, t0)
	t0 = pr.Ext12.ExptGS(t1)
	t2 = pr.Ext12.ExptGS(t0)
	t0 = pr.Ext12.FrobeniusSquare(t1)
	t1 = pr.Ext12.Conjugate(t1)
	t1 = pr.Ext12.Mul(t1, t2)
	t1 = pr.Ext12.Mul(t1, t0)
	z = pr.Ext12.Mul(z, t1)

	return z
}

// AssertFinalExponentiationIsOne checks that a Miller function output x lies in the
// same equivalence class as the reduced pairing. This replaces the final
// exponentiation step in-circuit.
// The method is inspired from [On Proving Pairings] paper by A. Novakovic and
// L. Eagen, and is based on a personal communication with A. Novakovic.
//
// [On Proving Pairings]: https://eprint.iacr.org/2024/640.pdf
func (pr *Pairing) AssertFinalExponentiationIsOne(x *GTEl) {
	tower := pr.ToTower(x)

	res, err := pr.curveF.NewHint(finalExpHint, 18, tower[0], tower[1], tower[2], tower[3], tower[4], tower[5], tower[6], tower[7], tower[8], tower[9], tower[10], tower[11])
	if err != nil {
		// err is non-nil only for invalid number of inputs
		panic(err)
	}

	residueWitness := pr.FromTower([12]*baseEl{res[0], res[1], res[2], res[3], res[4], res[5], res[6], res[7], res[8], res[9], res[10], res[11]})

	// Constrain residueWitness to be invertible (non-zero). The check below,
	// x·scalingFactor == residueWitness^(q-u), is homogeneous in the hint
	// outputs residueWitness and scalingFactor, so the all-zero witness would
	// satisfy it (0 == 0) for any x. Inverse asserts
	// residueWitness·residueWitness⁻¹ == 1, ruling that out.
	pr.Ext12.Inverse(residueWitness)

	// constrain cubicNonResiduePower to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - a001
	//     A1  =  0
	//     A2  =  a010 - a011
	//     A3  =  0
	//     A4  =  a020 - a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	scalingFactor := GTEl{
		A0:  *pr.curveF.Sub(res[12], res[13]),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(res[14], res[15]),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(res[16], res[17]),
		A5:  *pr.curveF.Zero(),
		A6:  *res[13],
		A7:  *pr.curveF.Zero(),
		A8:  *res[15],
		A9:  *pr.curveF.Zero(),
		A10: *res[17],
		A11: *pr.curveF.Zero(),
	}

	// Check that  x * scalingFactor == residueWitness^(q-u)
	// where u=-0xd201000000010000 is the BLS12-381 seed,
	// and residueWitness, scalingFactor from the hint.
	t0 := pr.Frobenius(residueWitness)
	// exponentiation by -u
	t1 := pr.ExptNeg(residueWitness)
	t0 = pr.Ext12.Mul(t0, t1)

	t1 = pr.Ext12.Mul(x, &scalingFactor)

	pr.AssertIsEqual(t0, t1)
}

// doubleAndAddStep doubles p1 and adds p2 to the result in affine coordinates.
// Then evaluates the lines going through p1 and p2 or -p2 (line1) and p1 and p1+p2 (line2).
// https://eprint.iacr.org/2022/1162 (Section 6.1)
func (pr *Pairing) doubleAndAddStep(p1, p2 *g2AffP) (*g2AffP, *lineEvaluation, *lineEvaluation) {

	var line1, line2 lineEvaluation
	var p g2AffP

	// compute λ1 = (y2-y1)/(x2-x1)
	n := pr.Ext2.Sub(&p1.Y, &p2.Y)
	d := pr.Ext2.Sub(&p1.X, &p2.X)
	λ1 := pr.divE2WithZeroGuard(n, d)

	// compute x3 =λ1²-x1-x2
	x30 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A0}, {&λ1.A1, &λ1.A1}, {&p1.X.A0}, {&p2.X.A0}}, []int{1, -1, -1, -1})
	x31 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A1}, {&p1.X.A1}, {&p2.X.A1}}, []int{2, -1, -1})
	x3 := &fields_bls12381.E2{A0: *x30, A1: *x31}

	// omit y3 computation

	// compute line1
	line1.R0 = *λ1
	line1.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ1.A0, &p1.X.A0}, {&λ1.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line1.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ1.A0, &p1.X.A1}, {&λ1.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	// compute λ2 = -λ1-2y1/(x3-x1)
	n = pr.Ext2.MulByConstElement(&p1.Y, big.NewInt(2))
	d = pr.Ext2.Sub(x3, &p1.X)
	λ2 := pr.divE2WithZeroGuard(n, d)
	λ2 = pr.Ext2.Add(λ2, λ1)
	λ2 = pr.Ext2.Neg(λ2)

	// compute x4 = λ2²-x1-x3
	x40 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &λ2.A0}, {&λ2.A1, &λ2.A1}, {&p1.X.A0}, {x30}}, []int{1, -1, -1, -1})
	x41 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &λ2.A1}, {&p1.X.A1}, {x31}}, []int{2, -1, -1})
	x4 := &fields_bls12381.E2{A0: *x40, A1: *x41}

	// compute y4 = λ2(x1 - x4)-y1
	y4 := pr.Ext2.Sub(&p1.X, x4)
	y40 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &y4.A0}, {&λ2.A1, &y4.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	y41 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &y4.A1}, {&λ2.A1, &y4.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	y4 = &fields_bls12381.E2{A0: *y40, A1: *y41}

	p.X = *x4
	p.Y = *y4

	// compute line2
	line2.R0 = *λ2
	line2.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ2.A0, &p1.X.A0}, {&λ2.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line2.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ2.A0, &p1.X.A1}, {&λ2.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	return &p, &line1, &line2
}

// doubleStep doubles p1 in affine coordinates, and evaluates the tangent line to p1.
// https://eprint.iacr.org/2022/1162 (Section 6.1)
func (pr *Pairing) doubleStep(p1 *g2AffP) (*g2AffP, *lineEvaluation) {

	var p g2AffP
	var line lineEvaluation

	// λ = 3x²/2y
	n := pr.Ext2.Square(&p1.X)
	n = pr.Ext2.MulByConstElement(n, big.NewInt(3))
	d := pr.Ext2.MulByConstElement(&p1.Y, big.NewInt(2))
	λ := pr.divE2WithZeroGuard(n, d)

	// xr = λ²-2x
	xr0 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &λ.A0}, {&λ.A1, &λ.A1}, {&p1.X.A0}}, []int{1, -1, -2})
	xr1 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &λ.A1}, {&p1.X.A1}}, []int{2, -2})
	xr := &fields_bls12381.E2{A0: *xr0, A1: *xr1}

	// yr = λ(x-xr)-y
	yr := pr.Ext2.Sub(&p1.X, xr)
	yr0 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A0}, {&λ.A1, &yr.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	yr1 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A1}, {&λ.A1, &yr.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	yr = &fields_bls12381.E2{A0: *yr0, A1: *yr1}

	p.X = *xr
	p.Y = *yr

	line.R0 = *λ
	line.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A0}, {&λ.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A1}, {&λ.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	return &p, &line

}

// divE2WithZeroGuard computes n/d as a line slope, but when d == 0 it returns 0
// with the quotient *constrained* to 0 rather than left as a free (prover-chosen)
// hint value. A plain DivUnchecked(n, 0) only enforces λ·0 == n, i.e. 0 == 0,
// which leaves λ unconstrained; that is the soundness gap when Q = (0,0)
// (the point at infinity) is fed to the Miller loop and every affine line
// evaluation becomes 0/0. Non-degenerate steps (d ≠ 0) are unchanged, and the
// degenerate value matches the honest 0/0 = 0 convention, so completeness (incl.
// legitimate G2-infinity inputs) is preserved.
func (pr *Pairing) divE2WithZeroGuard(n, d *fields_bls12381.E2) *fields_bls12381.E2 {
	dIsZero := pr.Ext2.IsZero(d)
	dSafe := pr.Ext2.Select(dIsZero, pr.Ext2.One(), d)
	λ := pr.Ext2.DivUnchecked(n, dSafe)
	return pr.Ext2.Select(dIsZero, pr.Ext2.Zero(), λ)
}

// tripleStep triples p1 in affine coordinates, and evaluates the line in Miller loop
func (pr *Pairing) tripleStep(p1 *g2AffP) (*g2AffP, *lineEvaluation, *lineEvaluation) {

	var line1, line2 lineEvaluation
	var res g2AffP

	// λ1 = 3x²/2y
	n := pr.Ext2.Square(&p1.X)
	three := big.NewInt(3)
	n = pr.Ext2.MulByConstElement(n, three)
	d := pr.Ext2.Double(&p1.Y)
	λ1 := pr.divE2WithZeroGuard(n, d)

	// compute line1
	line1.R0 = *λ1
	line1.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ1.A0, &p1.X.A0}, {&λ1.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line1.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ1.A0, &p1.X.A1}, {&λ1.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	// x2 = λ1²-2x
	x20 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A0}, {&λ1.A1, &λ1.A1}, {&p1.X.A0}}, []int{1, -1, -2})
	x21 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A1}, {&p1.X.A1}}, []int{2, -2})
	x2 := &fields_bls12381.E2{A0: *x20, A1: *x21}

	// omit yr computation, and
	// compute λ2 = 2y/(x2 − x) − λ1.
	x1x2 := pr.Ext2.Sub(&p1.X, x2)
	λ2 := pr.divE2WithZeroGuard(d, x1x2)
	λ2 = pr.Ext2.Sub(λ2, λ1)

	// compute line2
	line2.R0 = *λ2
	line2.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ2.A0, &p1.X.A0}, {&λ2.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line2.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ2.A0, &p1.X.A1}, {&λ2.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	// xr = λ²-x1-x2
	xr0 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &λ2.A0}, {&λ2.A1, &λ2.A1}, {&p1.X.A0}, {x20}}, []int{1, -1, -1, -1})
	xr1 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &λ2.A1}, {&p1.X.A1}, {x21}}, []int{2, -1, -1})
	xr := &fields_bls12381.E2{A0: *xr0, A1: *xr1}

	// yr = λ(x1-xr) - y1
	yr := pr.Ext2.Sub(&p1.X, xr)
	yr0 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &yr.A0}, {&λ2.A1, &yr.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	yr1 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &yr.A1}, {&λ2.A1, &yr.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	yr = &fields_bls12381.E2{A0: *yr0, A1: *yr1}

	res.X = *xr
	res.Y = *yr

	return &res, &line1, &line2
}

// MillerLoopAndMul computes the Miller loop between P and Q
// and multiplies it in 𝔽p¹² by previous.
//
// This method is needed for evmprecompiles/ecpair.
func (pr *Pairing) MillerLoopAndMul(P *G1Affine, Q *G2Affine, previous *GTEl) (*GTEl, error) {
	res, err := pr.MillerLoop([]*G1Affine{P}, []*G2Affine{Q})
	if err != nil {
		return nil, fmt.Errorf("miller loop: %w", err)
	}
	res = pr.Ext12.Conjugate(res)
	res = pr.Ext12.Mul(res, previous)
	return res, err
}

// AssertMillerLoopAndFinalExpIsOne computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous and checks that the result lies in the
// same equivalence class as the reduced pairing purported to be 1. This check
// replaces the final exponentiation step in-circuit and follows Section 4 of
// [On Proving Pairings] paper by A. Novakovic and L. Eagen.
//
// This method is needed for evmprecompiles/ecpair.
//
// [On Proving Pairings]: https://eprint.iacr.org/2024/640.pdf
func (pr *Pairing) AssertMillerLoopAndFinalExpIsOne(P *G1Affine, Q *G2Affine, previous *GTEl) {
	t2, err := pr.millerLoopAndFinalExpResult([]*G1Affine{P}, []*G2Affine{Q}, previous)
	if err != nil {
		// err is non-nil only for mismatched P and Q lengths, which cannot happen here
		panic(err)
	}
	pr.AssertIsEqual(t2, pr.Ext12.One())
}

// AssertMultiMillerLoopAndFinalExpIsOne computes the Miller loops between
// the pairs (P[i], Q[i]), multiplies their product in 𝔽p¹² by previous and
// asserts that the result lies in the same equivalence class as the reduced
// pairing purported to be 1. This check replaces the final exponentiation
// step in-circuit and follows Section 4 of [On Proving Pairings] paper by
// A. Novakovic and L. Eagen.
//
// This proves only the product ∏ e(Pᵢ,Qᵢ) · previous == 1, not the
// individual pairings.
//
// When Qᵢ.Lines is supplied, the precomputed lines are used directly and
// nothing constrains them to correspond to Qᵢ.P, so they must be compile-time
// constants — see [ErrNonConstantLines].
//
// It returns an error if P and Q are empty or have different lengths.
//
// [On Proving Pairings]: https://eprint.iacr.org/2024/640.pdf
func (pr *Pairing) AssertMultiMillerLoopAndFinalExpIsOne(P []*G1Affine, Q []*G2Affine, previous *GTEl) error {
	t2, err := pr.millerLoopAndFinalExpResult(P, Q, previous)
	if err != nil {
		return err
	}
	pr.AssertIsEqual(t2, pr.Ext12.One())
	return nil
}

// millerLoopAndFinalExpResult computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous and returns the result. It returns an
// error if P and Q are empty or have different lengths.
func (pr *Pairing) millerLoopAndFinalExpResult(P []*G1Affine, Q []*G2Affine, previous *GTEl) (*GTEl, error) {
	nP := len(P)
	nQ := len(Q)
	if nP == 0 || nP != nQ {
		return nil, fmt.Errorf("mismatched number of P and Q points: got %d and %d, expected equal and non-zero", nP, nQ)
	}
	tower := pr.ToTower(previous)

	inputs := make([]*baseEl, 0, 2*nP+4*nQ+12)
	for _, p := range P {
		inputs = append(inputs, &p.X, &p.Y)
	}
	for _, q := range Q {
		inputs = append(inputs, &q.P.X.A0, &q.P.X.A1, &q.P.Y.A0, &q.P.Y.A1)
	}
	inputs = append(inputs, tower[0], tower[1], tower[2], tower[3], tower[4], tower[5], tower[6], tower[7], tower[8], tower[9], tower[10], tower[11])

	// hint the non-residue witness
	hint, err := pr.curveF.NewHint(millerLoopAndCheckFinalExpHint, 18, inputs...)
	if err != nil {
		// err is non-nil only for invalid number of inputs
		panic(err)
	}
	residueWitnessInv := pr.Ext12.FromTower([12]*baseEl{hint[0], hint[1], hint[2], hint[3], hint[4], hint[5], hint[6], hint[7], hint[8], hint[9], hint[10], hint[11]})
	// constrain scalingFactor to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - a001
	//     A1  =  0
	//     A2  =  a010 - a011
	//     A3  =  0
	//     A4  =  a020 - a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	scalingFactor := GTEl{
		A0:  *pr.curveF.Sub(hint[12], hint[13]),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(hint[14], hint[15]),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(hint[16], hint[17]),
		A5:  *pr.curveF.Zero(),
		A6:  *hint[13],
		A7:  *pr.curveF.Zero(),
		A8:  *hint[15],
		A9:  *pr.curveF.Zero(),
		A10: *hint[17],
		A11: *pr.curveF.Zero(),
	}

	lines, err := pr.prepareLines(Q)
	if err != nil {
		return nil, err
	}

	res, err := pr.millerLoopLines(P, lines, residueWitnessInv, false)
	if err != nil {
		return nil, fmt.Errorf("miller loop: %w", err)
	}
	res = pr.Ext12.Conjugate(res)

	// multiply by previous multi-Miller function
	res = pr.Ext12.Mul(res, previous)

	// Check that: MillerLoop(P,Q) * scalingFactor * residueWitnessInv^(p-x₀) == 1
	// where u=-0xd201000000010000 is the BLS12-381 seed, and residueWitnessInv,
	// scalingFactor from the hint.
	// Note that res is already MillerLoop(P,Q) * residueWitnessInv^{-x₀} since
	// we initialized the Miller loop accumulator with residueWitnessInv.
	// So we only need to check that:
	// 		res * scalingFactor * residueWitnessInv^p == 1
	res = pr.Ext12.Mul(res, &scalingFactor)
	t0 := pr.Frobenius(residueWitnessInv)
	res = pr.Ext12.Mul(res, t0)

	return res, nil
}

// IsMillerLoopAndFinalExpOne computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous and returns a boolean indicating if
// the result lies in the same equivalence class as the reduced pairing
// purported to be 1.
//
// SECURITY: the returned bit is one-sided. A return value of 1 proves the
// product is 1. A return value of 0 proves NOTHING: the residue witness is
// only constrained to be invertible, so a prover can always force 0. Do not
// use this result to attest a pairing-check failure.
//
// Concretely, the residue witness and the scaling factor come from
// [millerLoopAndCheckFinalExpHint]. The witness is constrained only to be
// invertible and the scaling factor only to have the shape of an 𝔽p⁶ element;
// neither is pinned to a value. A malicious prover that replaces the hint
// (residue witness 1, scaling factor 0) makes the returned value 0 while the
// product is in fact 1, and the circuit stays satisfiable. The converse is
// impossible: a returned 1 does prove the product is 1.
//
// Use [Pairing.AssertMillerLoopAndFinalExpIsOne] when the product must be 1,
// and [Pairing.IsMillerLoopAndFinalExpOneSound] when the bit itself has to be
// trusted in both directions (it runs a real final exponentiation and is
// therefore considerably more expensive).
//
// This method is needed for evmprecompiles/ecpair.
//
// [On Proving Pairings]: https://eprint.iacr.org/2024/640.pdf
func (pr *Pairing) IsMillerLoopAndFinalExpOne(P *G1Affine, Q *G2Affine, previous *GTEl) frontend.Variable {
	t2, err := pr.millerLoopAndFinalExpResult([]*G1Affine{P}, []*G2Affine{Q}, previous)
	if err != nil {
		// err is non-nil only for mismatched P and Q lengths, which cannot happen here
		panic(err)
	}

	res := pr.IsEqual(t2, pr.Ext12.One())
	return res
}

// IsMillerLoopAndFinalExpOneSound computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous, applies a real final exponentiation and
// returns a boolean indicating whether the reduced pairing is 1.
//
// Unlike [Pairing.IsMillerLoopAndFinalExpOne], the returned bit is sound in
// both directions: it is 1 if and only if ∏ e(P,Q)·previous == 1. Nothing in
// the computation is prover-supplied, so the bit may be used to attest a
// pairing-check failure.
//
// It is significantly more expensive than [Pairing.IsMillerLoopAndFinalExpOne]
// because proving f^((p¹²-1)/r) ≠ 1 requires the order-r component of f, i.e.
// an exponentiation of full final-exponentiation weight. There is no known
// cheaper sound argument for the ≠ 1 direction.
func (pr *Pairing) IsMillerLoopAndFinalExpOneSound(P *G1Affine, Q *G2Affine, previous *GTEl) frontend.Variable {
	ml, err := pr.MillerLoopAndMul(P, Q, previous)
	if err != nil {
		// err is non-nil only for mismatched P and Q lengths, which cannot happen here
		panic(err)
	}
	res := pr.FinalExponentiation(ml)
	return pr.IsEqual(res, pr.Ext12.One())
}

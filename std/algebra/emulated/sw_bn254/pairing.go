package sw_bn254

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	fp_bn "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/internal/kvstore"
	"github.com/consensys/gnark/std/algebra/emulated/fields_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/emulated"
)

type baseEl = emulated.Element[BaseField]
type GTEl = fields_bn254.E12

type Pairing struct {
	api frontend.API
	*fields_bn254.Ext12
	*fields_bn254.Ext2
	curveF *emulated.Field[BaseField]
	curve  *sw_emulated.Curve[BaseField, ScalarField]
	g2     *G2
	bTwist *fields_bn254.E2

	// computedLines caches line evaluations computed in-circuit, keyed by the
	// G2 input they were computed from. Scoped to this Pairing instance, and
	// hence to one builder.
	computedLines map[*G2Affine]*lineEvaluations
}

func NewGTEl(a bn254.GT) GTEl {
	var c0, c1, c2, c3, c4, c5, t fp_bn.Element
	t.SetUint64(9).Mul(&t, &a.C0.B0.A1)
	c0.Sub(&a.C0.B0.A0, &t)
	t.SetUint64(9).Mul(&t, &a.C1.B0.A1)
	c1.Sub(&a.C1.B0.A0, &t)
	t.SetUint64(9).Mul(&t, &a.C0.B1.A1)
	c2.Sub(&a.C0.B1.A0, &t)
	t.SetUint64(9).Mul(&t, &a.C1.B1.A1)
	c3.Sub(&a.C1.B1.A0, &t)
	t.SetUint64(9).Mul(&t, &a.C0.B2.A1)
	c4.Sub(&a.C0.B2.A0, &t)
	t.SetUint64(9).Mul(&t, &a.C1.B2.A1)
	c5.Sub(&a.C1.B2.A0, &t)

	return GTEl{
		A0:  emulated.ValueOf[emulated.BN254Fp](c0),
		A1:  emulated.ValueOf[emulated.BN254Fp](c1),
		A2:  emulated.ValueOf[emulated.BN254Fp](c2),
		A3:  emulated.ValueOf[emulated.BN254Fp](c3),
		A4:  emulated.ValueOf[emulated.BN254Fp](c4),
		A5:  emulated.ValueOf[emulated.BN254Fp](c5),
		A6:  emulated.ValueOf[emulated.BN254Fp](a.C0.B0.A1),
		A7:  emulated.ValueOf[emulated.BN254Fp](a.C1.B0.A1),
		A8:  emulated.ValueOf[emulated.BN254Fp](a.C0.B1.A1),
		A9:  emulated.ValueOf[emulated.BN254Fp](a.C1.B1.A1),
		A10: emulated.ValueOf[emulated.BN254Fp](a.C0.B2.A1),
		A11: emulated.ValueOf[emulated.BN254Fp](a.C1.B2.A1),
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
	curve, err := sw_emulated.New[BaseField, ScalarField](api, sw_emulated.GetBN254Params())
	if err != nil {
		return nil, fmt.Errorf("new curve: %w", err)
	}
	bTwist := fields_bn254.E2{
		A0: *ba.NewElement("19485874751759354771024239261021720505790618469301721065564631296452457478373"),
		A1: *ba.NewElement("266929791119991161246907387137283842545076965332900288569378510910307636690"),
	}
	g2, err := NewG2(api)
	if err != nil {
		return nil, fmt.Errorf("new g2: %w", err)
	}
	pr := &Pairing{
		api:    api,
		Ext12:  fields_bn254.NewExt12(api),
		Ext2:   fields_bn254.NewExt2(api),
		curveF: ba,
		curve:  curve,
		g2:     g2,
		bTwist: &bTwist,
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

// FinalExponentiation computes the exponentiation (∏ᵢ zᵢ)ᵈ
// where d = (p¹²-1)/r = (p¹²-1)/Φ₁₂(p) ⋅ Φ₁₂(p)/r = (p⁶-1)(p²+1)(p⁴ - p² +1)/r
// we use instead d=s ⋅ (p⁶-1)(p²+1)(p⁴ - p² +1)/r
// where s is the cofactor 2x₀(6x₀²+3x₀+1)
func (pr *Pairing) FinalExponentiation(e *GTEl) *GTEl {
	// Easy part
	// (p⁶-1)(p²+1)
	t0 := pr.Ext12.Conjugate(e)
	e = pr.Ext12.Inverse(e)
	t0 = pr.Ext12.Mul(t0, e)
	e = pr.Ext12.FrobeniusSquare(t0)
	e = pr.Ext12.Mul(e, t0)

	// Hard part (up to permutation)
	// 2x₀(6x₀²+3x₀+1)(p⁴-p²+1)/r
	// Duquesne and Ghammam
	// https://eprint.iacr.org/2015/192.pdf
	// Fuentes et al. (alg. 6)
	t0 = pr.Ext12.Expt(e)
	t0 = pr.Ext12.Conjugate(t0)
	t0 = pr.Ext12.CyclotomicSquareGS(t0)
	t1 := pr.Ext12.CyclotomicSquareGS(t0)
	t1 = pr.Ext12.Mul(t0, t1)
	t2 := pr.Ext12.Expt(t1)
	t2 = pr.Ext12.Conjugate(t2)
	t3 := pr.Ext12.Conjugate(t1)
	t1 = pr.Ext12.Mul(t2, t3)
	t3 = pr.Ext12.CyclotomicSquareGS(t2)
	t4 := pr.Ext12.Expt(t3)
	t4 = pr.Ext12.Mul(t1, t4)
	t3 = pr.Ext12.Mul(t0, t4)
	t0 = pr.Ext12.Mul(t2, t4)
	t0 = pr.Ext12.Mul(e, t0)
	t2 = pr.Ext12.Frobenius(t3)
	t0 = pr.Ext12.Mul(t2, t0)
	t2 = pr.Ext12.FrobeniusSquare(t4)
	t0 = pr.Ext12.Mul(t2, t0)
	t2 = pr.Ext12.Conjugate(e)
	t2 = pr.Ext12.Mul(t2, t3)
	t2 = pr.Ext12.FrobeniusCube(t2)
	t0 = pr.Ext12.Mul(t2, t0)

	return t0
}

// AssertFinalExponentiationIsOne checks that a Miller function output x lies in the
// same equivalence class as the reduced pairing. This replaces the final
// exponentiation step in-circuit.
// The method follows Section 4 of [On Proving Pairings] paper by A. Novakovic and L. Eagen.
//
// [On Proving Pairings]: https://eprint.iacr.org/2024/640.pdf
func (pr *Pairing) AssertFinalExponentiationIsOne(a *GTEl) {
	tower := pr.Ext12.ToTower(a)

	res, err := pr.curveF.NewHint(finalExpHint, 18, tower[0], tower[1], tower[2], tower[3], tower[4], tower[5], tower[6], tower[7], tower[8], tower[9], tower[10], tower[11])
	if err != nil {
		// err is non-nil only for invalid number of inputs
		panic(err)
	}

	nine := big.NewInt(9)
	residueWitness := pr.Ext12.FromTower([12]*baseEl{res[0], res[1], res[2], res[3], res[4], res[5], res[6], res[7], res[8], res[9], res[10], res[11]})

	// Constrain residueWitness to be invertible (non-zero). The check below,
	// x·cubicNonResiduePower == residueWitness^λ, is homogeneous in the hint
	// outputs residueWitness and cubicNonResiduePower, so the all-zero witness
	// would satisfy it (0 == 0) for any x. Inverse asserts
	// residueWitness·residueWitness⁻¹ == 1, ruling that out.
	pr.Ext12.Inverse(residueWitness)

	// constrain cubicNonResiduePower to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - 9 * a001
	//     A1  =  0
	//     A2  =  a010 - 9 * a011
	//     A3  =  0
	//     A4  =  a020 - 9 * a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	cubicNonResiduePower := GTEl{
		A0:  *pr.curveF.Sub(res[12], pr.curveF.MulConst(res[13], nine)),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(res[14], pr.curveF.MulConst(res[15], nine)),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(res[16], pr.curveF.MulConst(res[17], nine)),
		A5:  *pr.curveF.Zero(),
		A6:  *res[13],
		A7:  *pr.curveF.Zero(),
		A8:  *res[15],
		A9:  *pr.curveF.Zero(),
		A10: *res[17],
		A11: *pr.curveF.Zero(),
	}

	// Check that  x * cubicNonResiduePower == residueWitness^λ
	// where λ = 6u + 2 + q^3 - q^2 + q, with u the BN254 seed
	// and residueWitness, cubicNonResiduePower from the hint.
	t2 := pr.Ext12.Mul(&cubicNonResiduePower, a)

	t1 := pr.Ext12.FrobeniusCube(residueWitness)
	t0 := pr.Ext12.FrobeniusSquare(residueWitness)
	t1 = pr.Ext12.DivUnchecked(t1, t0)
	t0 = pr.Ext12.Frobenius(residueWitness)
	t1 = pr.Ext12.Mul(t1, t0)

	// exponentiation by U=6u+2
	t0 = pr.Ext12.ExpByU(residueWitness)

	t0 = pr.Ext12.Mul(t0, t1)

	pr.AssertIsEqual(t0, t2)
}

// PairingCheck calculates the reduced pairing for a set of points and asserts
// if the result is one:
//
//	∏ᵢ e(Pᵢ, Qᵢ) =? 1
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
	residueWitnessInv := pr.Ext12.FromTower([12]*baseEl{hint[0], hint[1], hint[2], hint[3], hint[4], hint[5], hint[6], hint[7], hint[8], hint[9], hint[10], hint[11]})

	// constrain cubicNonResiduePower to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - 9 * a001
	//     A1  =  0
	//     A2  =  a010 - 9 * a011
	//     A3  =  0
	//     A4  =  a020 - 9 * a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	nine := big.NewInt(9)
	cubicNonResiduePower := GTEl{
		A0:  *pr.curveF.Sub(hint[12], pr.curveF.MulConst(hint[13], nine)),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(hint[14], pr.curveF.MulConst(hint[15], nine)),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(hint[16], pr.curveF.MulConst(hint[17], nine)),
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

	// Check that  res * cubicNonResiduePower * residueWitnessInv^λ' == 1
	// where λ' = q^3 - q^2 + q, with u the BN254 seed
	// and residueWitnessInv, cubicNonResiduePower from the hint.
	// Note that res is already MillerLoop(P,Q) * residueWitnessInv^{6x₀+2} since
	// we initialized the Miller loop accumulator with residueWitnessInv.
	t2 := pr.Ext12.Mul(&cubicNonResiduePower, res)

	t1 := pr.FrobeniusCube(residueWitnessInv)
	t0 := pr.FrobeniusSquare(residueWitnessInv)
	t1 = pr.Ext12.DivUnchecked(t1, t0)
	t0 = pr.Frobenius(residueWitnessInv)
	t1 = pr.Ext12.Mul(t1, t0)

	t2 = pr.Ext12.Mul(t2, t1)

	pr.AssertIsEqual(t2, pr.Ext12.One())

	return nil
}

func (pr *Pairing) IsEqual(x, y *GTEl) frontend.Variable {
	return pr.Ext12.IsEqual(x, y)
}

func (pr *Pairing) AssertIsEqual(x, y *GTEl) {
	pr.Ext12.AssertIsEqual(x, y)
}

func (pr *Pairing) AssertIsOnCurve(P *G1Affine) {
	pr.curve.AssertIsOnCurve(P)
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
				R0: fields_bn254.E2{
					A0: *pr.curveF.Mux(sel, lineR0A0...),
					A1: *pr.curveF.Mux(sel, lineR0A1...),
				},
				R1: fields_bn254.E2{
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

func (pr *Pairing) computeTwistEquation(Q *G2Affine) (left, right *fields_bn254.E2, isInfinity frontend.Variable) {
	// Twist: Y² == X³ + aX + b, where a=0 and b=3/(9+u)
	// (X,Y) ∈ {Y² == X³ + aX + b} U (0,0)

	// if Q=(0,0) we assign b=0 otherwise 3/(9+u), and continue
	isInfinity = pr.api.And(pr.Ext2.IsZero(&Q.P.X), pr.Ext2.IsZero(&Q.P.Y))
	b := pr.Ext2.Select(isInfinity, pr.Ext2.Zero(), pr.bTwist)

	left = pr.Ext2.Square(&Q.P.Y)
	right = pr.Ext2.Cube(&Q.P.X)
	right = pr.Ext2.Add(right, b)
	return left, right, isInfinity
}

func (pr *Pairing) AssertIsOnTwist(Q *G2Affine) {
	left, right, _ := pr.computeTwistEquation(Q)
	pr.Ext2.AssertIsEqual(left, right)
}

// IsOnTwist returns a boolean indicating if the G2 point is in the twist.
func (pr *Pairing) IsOnTwist(Q *G2Affine) frontend.Variable {
	left, right, _ := pr.computeTwistEquation(Q)
	diff := pr.Ext2.Sub(left, right)
	return pr.Ext2.IsZero(diff)
}

func (pr *Pairing) AssertIsOnG1(P *G1Affine) {
	// BN254 has a prime order, so we only
	// 1- Check P is on the curve
	pr.AssertIsOnCurve(P)
}

// computeG2ShortVector computes ψ³([2x₀]Q) - ψ²([x₀]Q) - ψ([x₀]Q) - [x₀]Q
func (pr *Pairing) computeG2ShortVector(Q *G2Affine) (_Q *G2Affine) {
	// [x₀]Q
	xQ := pr.g2.scalarMulBySeed(Q)
	// ψ([x₀]Q)
	psixQ := pr.g2.psi(xQ)
	// ψ²([x₀]Q) = -ϕ([x₀]Q)
	psi2xQ := pr.g2.phi(xQ)
	// ψ³([2x₀]Q)
	psi3xxQ := pr.g2.double(psi2xQ)
	psi3xxQ = pr.g2.psi(psi3xxQ)

	// _Q = ψ³([2x₀]Q) - ψ²([x₀]Q) - ψ([x₀]Q) - [x₀]Q
	_Q = pr.g2.sub(psi3xxQ, psi2xQ)
	_Q = pr.g2.sub(_Q, psixQ)
	_Q = pr.g2.sub(_Q, xQ)
	return _Q
}

func (pr *Pairing) AssertIsOnG2(Q *G2Affine) {
	// 1- Check Q is on the curve. (0,0) is considered on the twist.
	left, right, isInfinity := pr.computeTwistEquation(Q)
	pr.Ext2.AssertIsEqual(left, right)

	// 2- Check Q has the right subgroup order
	// 		[r]Q == 0 <==>  ψ³([2x₀]Q) - ψ²([x₀]Q) - ψ([x₀]Q) - [x₀]Q == Q
	// This is a valid short vector since x₀ ≠ 5422 mod 2196.
	// See Sec. 3.1.2 (Example 1) in https://eprint.iacr.org/2022/348.
	//
	// Swap (0,0) for the G2 generator so computeG2ShortVector never hits 0/0
	// slopes; every finite on-twist point has all nonzero denominators.
	Q = pr.g2.Select(isInfinity, &G2Affine{P: *pr.g2.g2Gen}, Q)
	_Q := pr.computeG2ShortVector(Q)
	pr.g2.AssertIsEqual(Q, _Q)
}

// IsOnG2 returns a boolean indicating if the G2 point is on the curve and in
// the subgroup. The point at infinity, encoded (0,0), is in G2.
func (pr *Pairing) IsOnG2(Q *G2Affine) frontend.Variable {
	// 1 - is Q on curve. (0,0) is considered on the twist.
	left, right, isInfinity := pr.computeTwistEquation(Q)
	isOnCurve := pr.Ext2.IsZero(pr.Ext2.Sub(left, right))
	// 2 - is Q in the subgroup.
	//
	// computeG2ShortVector uses incomplete affine formulas. Every finite point
	// Q ∈ E'(Fp²) \ {O} has all nonzero denominators:
	//   - all 156 denominator multiples in scalarMulBySeed are coprime to
	//     #E'(Fp²) = r·(2p - r) (and gcd(x₀, r·(2p - r)) = 1),
	//   - #E'(Fp²) is odd (no 2-torsion), so double(psi2xQ) never divides by 0,
	//   - ψ² = ϕ identically on E'(Fp²), so ψ⁴ - ψ² + 1 = 0, and the six p = ±q
	//     collision endomorphisms across the three sub calls have Z[ζ₁₂]-norms
	//     in {4, 13, 36, 37}, all coprime to r·(2p - r) (see
	//     TestBN254G2ShortVectorChainGCD).
	// For (0,0) and off-twist points the membership bit is already fixed by
	// step 1 (1 and 0 respectively), so we substitute the G2 generator (a
	// finite on-twist point in G2, returning isInSubgroup = 1).
	useQ := pr.api.And(isOnCurve, pr.api.Sub(1, isInfinity))
	Q = pr.g2.Select(useQ, Q, &G2Affine{P: *pr.g2.g2Gen})
	_Q := pr.computeG2ShortVector(Q)
	isInSubgroup := pr.g2.IsEqual(Q, _Q)
	return pr.api.And(isOnCurve, isInSubgroup)
}

// loopCounter = 6x₀+2 = 29793968203157093288
//
// in 2-NAF
var loopCounter = [66]int8{
	0, 0, 0, 1, 0, 1, 0, -1, 0, 0, -1,
	0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0,
	0, 1, 0, -1, 0, 0, 0, 0, -1, 0, 0,
	1, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0,
	-1, 0, 0, -1, 0, 1, 0, -1, 0, 0, 0,
	-1, 0, -1, 0, 0, 0, 1, 0, -1, 0, 1,
}

// MillerLoop computes the multi-Miller loop
//
//	∏ᵢ { fᵢ_{6x₀+2,Q}(P) · ℓᵢ_{[6x₀+2]Q,π(Q)}(P) · ℓᵢ_{[6x₀+2]Q+π(Q),-π²(Q)}(P) }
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
// every Qᵢ. When Qᵢ carries no lines they are computed in-circuit (which also
// asserts Qᵢ.P is on the twist and in G2); when it does, they must be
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
		xNegOverY[k] = pr.curveF.Mul(&P[k].X, yInv[k])
		xNegOverY[k] = pr.curveF.Neg(xNegOverY[k])
	}

	// Compute f_{6x₀+2,Q}(P)
	var prodLines [10]*baseEl
	res := pr.Ext12.One()

	var initInv GTEl
	if init != nil {
		res = init
		initInv = *pr.Ext12.Inverse(init)
	}

	j := len(loopCounter) - 2
	if first {
		// i = j
		// k = 0
		c3 := pr.Ext2.MulByElement(&lines[0][0][j].R0, xNegOverY[0])
		c4 := pr.Ext2.MulByElement(&lines[0][0][j].R1, yInv[0])
		nine := big.NewInt(9)
		res = &GTEl{
			A0:  *pr.curveF.One(),
			A1:  *pr.curveF.Sub(&c3.A0, pr.curveF.MulConst(&c3.A1, nine)),
			A2:  *pr.curveF.Zero(),
			A3:  *pr.curveF.Sub(&c4.A0, pr.curveF.MulConst(&c4.A1, nine)),
			A4:  *pr.curveF.Zero(),
			A5:  *pr.curveF.Zero(),
			A6:  *pr.curveF.Zero(),
			A7:  c3.A1,
			A8:  *pr.curveF.Zero(),
			A9:  c4.A1,
			A10: *pr.curveF.Zero(),
			A11: *pr.curveF.Zero(),
		}

		if n >= 2 {
			// k = 1, separately to avoid MulBy01379 (res × ℓ)
			// (res is also a line at this point, so we use Mul01379By01379 ℓ × ℓ)
			// line evaluation at P[1]
			prodLines = pr.Mul01379By01379(
				pr.Ext2.MulByElement(&lines[1][0][j].R0, xNegOverY[1]), //nolint: gosec // incorrectly flagged by gosec as out of bounds read (G602)
				pr.Ext2.MulByElement(&lines[1][0][j].R1, yInv[1]),      //nolint: gosec // incorrectly flagged by gosec as out of bounds read (G602)
				c3,
				c4,
			)
			res = &GTEl{
				A0:  *prodLines[0],
				A1:  *prodLines[1],
				A2:  *prodLines[2],
				A3:  *prodLines[3],
				A4:  *prodLines[4],
				A5:  *pr.curveF.Zero(),
				A6:  *prodLines[5],
				A7:  *prodLines[6],
				A8:  *prodLines[7],
				A9:  *prodLines[8],
				A10: *prodLines[9],
				A11: *pr.curveF.Zero(),
			}
		}

		if n >= 3 {
			// k >= 2: batch lines 2-by-2
			for k := 3; k < n; k += 2 {
				prodLines = pr.Mul01379By01379(
					pr.Ext2.MulByElement(&lines[k][0][j].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][0][j].R1, yInv[k]),
					pr.Ext2.MulByElement(&lines[k-1][0][j].R0, xNegOverY[k-1]),
					pr.Ext2.MulByElement(&lines[k-1][0][j].R1, yInv[k-1]),
				)
				res = pr.Ext12.MulBy012346789(res, prodLines)
			}
			// Handle remaining line if (n-2) is odd
			if (n-2)%2 != 0 {
				res = pr.MulBy01379(
					res,
					pr.Ext2.MulByElement(&lines[n-1][0][j].R0, xNegOverY[n-1]),
					pr.Ext2.MulByElement(&lines[n-1][0][j].R1, yInv[n-1]),
				)
			}
		}
		j--
	}

	for i := j; i >= 0; i-- {
		res = pr.Ext12.Square(res)

		switch loopCounter[i] {
		case 0:
			// Batch lines 2-by-2 across pairs using sparse×sparse multiplication
			for k := 1; k < n; k += 2 {
				prodLines = pr.Mul01379By01379(
					pr.Ext2.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.Ext2.MulByElement(&lines[k-1][0][i].R0, xNegOverY[k-1]),
					pr.Ext2.MulByElement(&lines[k-1][0][i].R1, yInv[k-1]),
				)
				res = pr.Ext12.MulBy012346789(res, prodLines)
			}
			// Handle odd remaining line
			if n%2 != 0 {
				res = pr.MulBy01379(
					res,
					pr.Ext2.MulByElement(&lines[n-1][0][i].R0, xNegOverY[n-1]),
					pr.Ext2.MulByElement(&lines[n-1][0][i].R1, yInv[n-1]),
				)
			}
		case 1:
			if init != nil {
				// multiply by init when bit=1
				res = pr.Ext12.Mul(res, init)
			}
			// ℓ × ℓ
			for k := 0; k < n; k++ {
				prodLines := pr.Mul01379By01379(
					pr.Ext2.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.Ext2.MulByElement(&lines[k][1][i].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][1][i].R1, yInv[k]),
				)
				// (ℓ × ℓ) × res
				res = pr.Ext12.MulBy012346789(res, prodLines)
			}
		case -1:
			if init != nil {
				// multiply by 1/init when bit=-1
				res = pr.Ext12.Mul(res, &initInv)
			}
			for k := 0; k < n; k++ {
				// ℓ × ℓ
				prodLines := pr.Mul01379By01379(
					pr.Ext2.MulByElement(&lines[k][0][i].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][0][i].R1, yInv[k]),
					pr.Ext2.MulByElement(&lines[k][1][i].R0, xNegOverY[k]),
					pr.Ext2.MulByElement(&lines[k][1][i].R1, yInv[k]),
				)
				// (ℓ × ℓ) × res
				res = pr.Ext12.MulBy012346789(res, prodLines)
			}
		default:
			panic(fmt.Sprintf("invalid loop counter value %d", loopCounter[i]))
		}
	}

	// Compute  ℓ_{[6x₀+2]Q,π(Q)}(P) · ℓ_{[6x₀+2]Q+π(Q),-π²(Q)}(P)
	// lines evaluations at P
	// and ℓ × ℓ
	for k := 0; k < n; k++ {
		prodLines = pr.Mul01379By01379(
			pr.Ext2.MulByElement(&lines[k][0][65].R0, xNegOverY[k]),
			pr.Ext2.MulByElement(&lines[k][0][65].R1, yInv[k]),
			pr.Ext2.MulByElement(&lines[k][1][65].R0, xNegOverY[k]),
			pr.Ext2.MulByElement(&lines[k][1][65].R1, yInv[k]),
		)
		res = pr.Ext12.MulBy012346789(res, prodLines)
	}

	return res, nil
}

// doubleAndAddStep doubles p1 and adds or subs p2 to the result in affine coordinates, based on the isSub boolean.
// Then evaluates the lines going through p1 and p2 or -p2 (line1) and p1 and p1+p2 or p1-p2 (line2).
// https://eprint.iacr.org/2022/1162 (Section 6.1)
func (pr *Pairing) doubleAndAddStep(p1, p2 *g2AffP, isSub bool) (*g2AffP, *lineEvaluation, *lineEvaluation) {

	var line1, line2 lineEvaluation
	var p g2AffP

	// compute λ1 = (y1-y2)/(x1-x2) or λ1 = (y1+y2)/(x1-x2) if isSub is true
	var n *fields_bn254.E2
	if isSub {
		n = pr.Ext2.Add(&p1.Y, &p2.Y)
	} else {
		n = pr.Ext2.Sub(&p1.Y, &p2.Y)
	}
	d := pr.Ext2.Sub(&p1.X, &p2.X)
	λ1 := pr.divE2WithZeroGuard(n, d)

	// compute x3 =λ1²-x1-x2
	x30 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A0}, {&λ1.A1, &λ1.A1}, {&p1.X.A0}, {&p2.X.A0}}, []int{1, -1, -1, -1})
	x31 := pr.curveF.Eval([][]*baseEl{{&λ1.A0, &λ1.A1}, {&p1.X.A1}, {&p2.X.A1}}, []int{2, -1, -1})
	x3 := &fields_bn254.E2{A0: *x30, A1: *x31}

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
	x4 := &fields_bn254.E2{A0: *x40, A1: *x41}

	// compute y4 = λ2(x1 - x4)-y1
	y4 := pr.Ext2.Sub(&p1.X, x4)
	y40 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &y4.A0}, {&λ2.A1, &y4.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	y41 := pr.curveF.Eval([][]*baseEl{{&λ2.A0, &y4.A1}, {&λ2.A1, &y4.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	y4 = &fields_bn254.E2{A0: *y40, A1: *y41}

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
	xr := &fields_bn254.E2{A0: *xr0, A1: *xr1}

	// yr = λ(x-xr)-y
	yr := pr.Ext2.Sub(&p1.X, xr)
	yr0 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A0}, {&λ.A1, &yr.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	yr1 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A1}, {&λ.A1, &yr.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	yr = &fields_bn254.E2{A0: *yr0, A1: *yr1}

	p.X = *xr
	p.Y = *yr

	line.R0 = *λ
	line.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A0}, {&λ.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A1}, {&λ.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	return &p, &line

}

// addStep adds p1 and p2 in affine coordinates, and evaluates the line through p1 and p2.
// https://eprint.iacr.org/2022/1162 (Section 6.1)
func (pr *Pairing) addStep(p1, p2 *g2AffP) (*g2AffP, *lineEvaluation) {

	// compute λ = (y2-y1)/(x2-x1)
	p2ypy := pr.Ext2.Sub(&p2.Y, &p1.Y)
	p2xpx := pr.Ext2.Sub(&p2.X, &p1.X)
	λ := pr.divE2WithZeroGuard(p2ypy, p2xpx)

	// xr = λ²-x1-x2
	xr0 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &λ.A0}, {&λ.A1, &λ.A1}, {&p1.X.A0}, {&p2.X.A0}}, []int{1, -1, -1, -1})
	xr1 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &λ.A1}, {&p1.X.A1}, {&p2.X.A1}}, []int{2, -1, -1})
	xr := &fields_bn254.E2{A0: *xr0, A1: *xr1}

	// yr = λ(x1-xr) - y1
	yr := pr.Ext2.Sub(&p1.X, xr)
	yr0 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A0}, {&λ.A1, &yr.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	yr1 := pr.curveF.Eval([][]*baseEl{{&λ.A0, &yr.A1}, {&λ.A1, &yr.A0}, {&p1.Y.A1}}, []int{1, 1, -1})
	yr = &fields_bn254.E2{A0: *yr0, A1: *yr1}

	var res g2AffP
	res.X = *xr
	res.Y = *yr

	var line lineEvaluation
	line.R0 = *λ
	line.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A0}, {&λ.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A1}, {&λ.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	return &res, &line

}

// lineCompute computes the line through p1 and p2, but does not compute p1+p2.
func (pr *Pairing) lineCompute(p1, p2 *g2AffP) *lineEvaluation {

	// compute λ = (y2+y1)/(x2-x1)
	qypy := pr.Ext2.Add(&p1.Y, &p2.Y)
	qxpx := pr.Ext2.Sub(&p1.X, &p2.X)
	λ := pr.divE2WithZeroGuard(qypy, qxpx)

	var line lineEvaluation
	line.R0 = *λ
	line.R1.A0 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A0}, {&λ.A1, &p1.X.A1}, {&p1.Y.A0}}, []int{1, -1, -1})
	line.R1.A1 = *pr.curveF.Eval([][]*baseEl{{&λ.A0, &p1.X.A1}, {&λ.A1, &p1.X.A0}, {&p1.Y.A1}}, []int{1, 1, -1})

	return &line

}

// divE2WithZeroGuard computes n/d as a line slope, but when d == 0 it returns 0
// with the quotient *constrained* to 0 rather than left as a free (prover-chosen)
// hint value. A plain DivUnchecked(n, 0) only enforces λ·0 == n, i.e. 0 == 0,
// which leaves λ unconstrained; that is the soundness gap when Q = (0,0)
// (the point at infinity) is fed to the Miller loop and every affine line
// evaluation becomes 0/0. Non-degenerate steps (d ≠ 0) are unchanged, and the
// degenerate value matches the honest 0/0 = 0 convention, so completeness (incl.
// legitimate G2-infinity inputs) is preserved.
func (pr *Pairing) divE2WithZeroGuard(n, d *fields_bn254.E2) *fields_bn254.E2 {
	dIsZero := pr.Ext2.IsZero(d)
	dSafe := pr.Ext2.Select(dIsZero, pr.Ext2.One(), d)
	λ := pr.Ext2.DivUnchecked(n, dSafe)
	return pr.Ext2.Select(dIsZero, pr.Ext2.Zero(), λ)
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
	res = pr.Ext12.Mul(res, previous)
	return res, err
}

// millerLoopAndFinalExpResult computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous and returns the result. It returns an
// error if P and Q are empty or have different lengths.
func (pr *Pairing) millerLoopAndFinalExpResult(P []*G1Affine, Q []*G2Affine, previous *GTEl) (*GTEl, error) {
	tower := pr.ToTower(previous)

	nP := len(P)
	nQ := len(Q)
	if nP == 0 || nP != nQ {
		return nil, fmt.Errorf("mismatched number of P and Q points: got %d and %d, expected equal and non-zero", nP, nQ)
	}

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
	residueWitness := pr.Ext12.FromTower([12]*baseEl{hint[0], hint[1], hint[2], hint[3], hint[4], hint[5], hint[6], hint[7], hint[8], hint[9], hint[10], hint[11]})

	// constrain cubicNonResiduePower to be in Fp6
	// that is: a100=a101=a110=a111=a120=a121=0
	// or
	//     A0  =  a000 - 9 * a001
	//     A1  =  0
	//     A2  =  a010 - 9 * a011
	//     A3  =  0
	//     A4  =  a020 - 9 * a021
	//     A5  =  0
	//     A6  =  a001
	//     A7  =  0
	//     A8  =  a011
	//     A9  =  0
	//     A10 =  a021
	//     A11 =  0
	nine := big.NewInt(9)
	cubicNonResiduePower := GTEl{
		A0:  *pr.curveF.Sub(hint[12], pr.curveF.MulConst(hint[13], nine)),
		A1:  *pr.curveF.Zero(),
		A2:  *pr.curveF.Sub(hint[14], pr.curveF.MulConst(hint[15], nine)),
		A3:  *pr.curveF.Zero(),
		A4:  *pr.curveF.Sub(hint[16], pr.curveF.MulConst(hint[17], nine)),
		A5:  *pr.curveF.Zero(),
		A6:  *hint[13],
		A7:  *pr.curveF.Zero(),
		A8:  *hint[15],
		A9:  *pr.curveF.Zero(),
		A10: *hint[17],
		A11: *pr.curveF.Zero(),
	}

	// residueWitnessInv = 1 / residueWitness
	residueWitnessInv := pr.Ext12.Inverse(residueWitness)

	lines, err := pr.prepareLines(Q)
	if err != nil {
		return nil, err
	}

	res, err := pr.millerLoopLines(
		P,
		lines,
		residueWitnessInv,
		false,
	)
	if err != nil {
		return nil, fmt.Errorf("miller loop: %w", err)
	}

	// multiply by previous multi-Miller function
	res = pr.Ext12.Mul(res, previous)

	// Check that  res * cubicNonResiduePower * residueWitnessInv^λ' == 1
	// where λ' = q^3 - q^2 + q, with u the BN254 seed
	// and residueWitnessInv, cubicNonResiduePower from the hint.
	// Note that res is already MillerLoop(P,Q) * residueWitnessInv^{6x₀+2} since
	// we initialized the Miller loop accumulator with residueWitnessInv.
	t2 := pr.Ext12.Mul(&cubicNonResiduePower, res)

	t1 := pr.FrobeniusCube(residueWitnessInv)
	t0 := pr.FrobeniusSquare(residueWitness)
	t1 = pr.Ext12.Mul(t1, t0)
	t0 = pr.Frobenius(residueWitnessInv)
	t1 = pr.Ext12.Mul(t1, t0)

	t2 = pr.Ext12.Mul(t2, t1)

	return t2, nil
}

// IsMillerLoopAndFinalExpOne computes the Miller loop between P and Q,
// multiplies it in 𝔽p¹² by previous and returns a boolean indicating if
// the result lies in the same equivalence class as the reduced pairing
// purported to be 1. This check replaces the final exponentiation step
// in-circuit and follows Section 4 of [On Proving Pairings] paper by A.
// Novakovic and L. Eagen.
//
// SECURITY: the returned bit is one-sided. A return value of 1 proves the
// product is 1. A return value of 0 proves NOTHING: the residue witness is
// only constrained to be invertible, so a prover can always force 0. Do not
// use this result to attest a pairing-check failure.
//
// Concretely, the residue witness and the cubic non-residue power come from
// [millerLoopAndCheckFinalExpHint]. The witness is constrained only to be
// invertible and the cubic non-residue power only to have the shape of an
// 𝔽p⁶ element; neither is pinned to a value. A malicious prover that replaces
// the hint (residue witness 1, cubic non-residue power 0) makes the returned
// value 0 while the product is in fact 1, and the circuit stays satisfiable.
// The converse is impossible: a returned 1 does prove the product is 1.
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

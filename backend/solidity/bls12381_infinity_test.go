package solidity_test

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	fr_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	fft_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	h2f_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/hash_to_field"
	pedersen_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/pedersen"
	kzg_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"
	fr_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	fft_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	fiatshamir "github.com/consensys/gnark-crypto/fiat-shamir"
	"github.com/consensys/gnark/backend"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	plonk_bls12381 "github.com/consensys/gnark/backend/plonk/bls12-381"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/test"
	"github.com/consensys/gnark/test/solcheck"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/sha3"
)

func g1MulBLS12381(g1 bls12381.G1Affine, s fr_bls12381.Element) bls12381.G1Affine {
	var bi big.Int
	s.BigInt(&bi)
	var out bls12381.G1Affine
	out.ScalarMultiplication(&g1, &bi)
	return out
}

func g2MulBLS12381(g2 bls12381.G2Affine, s fr_bls12381.Element) bls12381.G2Affine {
	var bi big.Int
	s.BigInt(&bi)
	var out bls12381.G2Affine
	out.ScalarMultiplication(&g2, &bi)
	return out
}

func g1MulBN254(g1 bn254.G1Affine, s fr_bn254.Element) bn254.G1Affine {
	var bi big.Int
	s.BigInt(&bi)
	var out bn254.G1Affine
	out.ScalarMultiplication(&g1, &bi)
	return out
}

func compileSolidityVerifier(t *testing.T, vk solidity.VerifyingKey, opts ...solidity.ExportOption) string {
	t.Helper()
	dir := t.TempDir()
	solPath := filepath.Join(dir, "verifier.sol")
	f, err := os.Create(solPath)
	require.NoError(t, err)
	require.NoError(t, vk.ExportSolidity(f, opts...))
	require.NoError(t, f.Close())
	require.NoError(t, solcheck.Generate(dir, "verifier.sol"))
	return dir
}

// TestGroth16BLS12381CanonicalInfinity verifies that the BLS12-381 Groth16
// Solidity verifier translates canonical gnark infinity (0x40 || 0^95 for G1,
// 0x40 || 0^191 for G2) to EIP-2537 all-zeros while preserving raw calldata
// bytes for commitment hashing, and rejects both unflagged all-zeros and
// non-zero payloads carrying the 0x40 infinity bit.
func TestGroth16BLS12381CanonicalInfinity(t *testing.T) {
	_, _, g1, g2 := bls12381.Generators()

	alpha := fr_bls12381.NewElement(2)
	beta := fr_bls12381.NewElement(3)
	gamma := fr_bls12381.NewElement(5)
	delta := fr_bls12381.NewElement(7)
	k0 := fr_bls12381.NewElement(11)
	k1 := fr_bls12381.NewElement(13)
	k2 := fr_bls12381.NewElement(17)
	sigma := fr_bls12381.NewElement(19)
	pubX := fr_bls12381.NewElement(23)

	pubBytes := pubX.Marshal()

	t.Run("no-commitment", func(t *testing.T) {
		vk := &groth16_bls12381.VerifyingKey{}
		vk.G1.Alpha = g1MulBLS12381(g1, alpha)
		vk.G2.Beta = g2MulBLS12381(g2, beta)
		vk.G2.Gamma = g2MulBLS12381(g2, gamma)
		vk.G2.Delta = g2MulBLS12381(g2, delta)
		vk.G1.K = []bls12381.G1Affine{g1MulBLS12381(g1, k0), g1MulBLS12381(g1, k1)}
		require.NoError(t, vk.Precompute())

		// rhs = alpha*beta + (k0 + pubX*k1)*gamma
		var lPub, rhs, negRhsDivDelta fr_bls12381.Element
		lPub.Mul(&pubX, &k1).Add(&lPub, &k0)
		rhs.Mul(&alpha, &beta)
		var tmp fr_bls12381.Element
		tmp.Mul(&lPub, &gamma)
		rhs.Add(&rhs, &tmp)
		negRhsDivDelta.Neg(&rhs).Div(&negRhsDivDelta, &delta)

		proofCInf := &groth16_bls12381.Proof{
			Ar:  g1MulBLS12381(g1, rhs),
			Bs:  g2,
			Krs: bls12381.G1Affine{}, // infinity -> 0x40 || 0^95
		}
		proofBInf := &groth16_bls12381.Proof{
			Ar:  g1,
			Bs:  bls12381.G2Affine{}, // infinity -> 0x40 || 0^191
			Krs: g1MulBLS12381(g1, negRhsDivDelta),
		}
		proofAInf := &groth16_bls12381.Proof{
			Ar:  bls12381.G1Affine{}, // infinity -> 0x40 || 0^95
			Bs:  g2,
			Krs: g1MulBLS12381(g1, negRhsDivDelta),
		}

		for name, p := range map[string]*groth16_bls12381.Proof{
			"C=inf": proofCInf,
			"B=inf": proofBInf,
			"A=inf": proofAInf,
		} {
			require.NoError(t, groth16_bls12381.Verify(p, vk, fr_bls12381.Vector{pubX}), name)
		}

		var solBuf bytes.Buffer
		require.NoError(t, vk.ExportSolidity(&solBuf))
		if !test.SolcCheck {
			return
		}

		dir := compileSolidityVerifier(t, vk)

		// Canonical infinity encodings must verify.
		for _, tc := range []struct {
			name  string
			proof *groth16_bls12381.Proof
		}{
			{"C=inf", proofCInf},
			{"B=inf", proofBInf},
			{"A=inf", proofAInf},
		} {
			require.NoError(t, solcheck.Verify(dir, solcheck.Proof{
				Backend:      backend.GROTH16,
				Curve:        ecc.BLS12_381,
				Proof:        tc.proof.MarshalSolidity(),
				PublicInputs: pubBytes,
			}), tc.name)
		}

		// Unflagged all-zeros and 0x40 OR'd onto a valid non-infinity point must
		// be rejected for A, B, and C. Setting 0x40 on a valid point catches
		// blind 0x40 masking (which would recover the valid point and accept).
		mutate := func(base []byte, off int, val byte) []byte {
			out := append([]byte(nil), base...)
			out[off] = val
			return out
		}
		setInfBit := func(base []byte, off int) []byte {
			require.Zero(t, base[off]&0x40, "expected valid non-infinity point at offset 0x%x", off)
			return mutate(base, off, base[off]|0x40)
		}
		rawC := proofCInf.MarshalSolidity()
		rawB := proofBInf.MarshalSolidity()
		rawA := proofAInf.MarshalSolidity()

		invalidCases := []struct {
			name  string
			bytes []byte
		}{
			{"C=unflagged-zero", mutate(rawC, 0x120, 0x00)},
			{"C=flag-on-valid-point", setInfBit(rawA, 0x120)},
			{"B=unflagged-zero", mutate(rawB, 0x60, 0x00)},
			{"B=flag-on-valid-point", setInfBit(rawC, 0x60)},
			{"A=unflagged-zero", mutate(rawA, 0x00, 0x00)},
			{"A=flag-on-valid-point", setInfBit(rawC, 0x00)},
		}
		for _, tc := range invalidCases {
			err := solcheck.Verify(dir, solcheck.Proof{
				Backend:      backend.GROTH16,
				Curve:        ecc.BLS12_381,
				Proof:        tc.bytes,
				PublicInputs: pubBytes,
			})
			require.Error(t, err, "expected invalid proof %s to fail", tc.name)
		}
	})

	t.Run("single-commitment", func(t *testing.T) {
		var negSigma fr_bls12381.Element
		negSigma.Neg(&sigma)

		vk := &groth16_bls12381.VerifyingKey{}
		vk.G1.Alpha = g1MulBLS12381(g1, alpha)
		vk.G2.Beta = g2MulBLS12381(g2, beta)
		vk.G2.Gamma = g2MulBLS12381(g2, gamma)
		vk.G2.Delta = g2MulBLS12381(g2, delta)
		vk.G1.K = []bls12381.G1Affine{
			g1MulBLS12381(g1, k0),
			g1MulBLS12381(g1, k1),
			g1MulBLS12381(g1, k2),
		}
		vk.PublicAndCommitmentCommitted = [][]int{{}}
		vk.CommitmentKeys = []pedersen_bls12381.VerifyingKey{{
			G:         g2,
			GSigmaNeg: g2MulBLS12381(g2, negSigma),
		}}
		require.NoError(t, vk.Precompute())

		// Commitment = O and PoK = O satisfy e(O, -sigma*G2)*e(O, G2) = 1.
		// Commitment hash must hash canonical raw bytes 0x40 || 0^95.
		var cInf bls12381.G1Affine
		h := sha3.NewLegacyKeccak256()
		h.Write(cInf.Marshal())
		var cHash fr_bls12381.Element
		cHash.SetBytes(h.Sum(nil))

		var lPub, rhs, tmp fr_bls12381.Element
		lPub.Mul(&pubX, &k1).Add(&lPub, &k0)
		tmp.Mul(&cHash, &k2)
		lPub.Add(&lPub, &tmp)
		rhs.Mul(&alpha, &beta)
		tmp.Mul(&lPub, &gamma)
		rhs.Add(&rhs, &tmp)

		proof := &groth16_bls12381.Proof{
			Ar:            g1MulBLS12381(g1, rhs),
			Bs:            g2,
			Krs:           bls12381.G1Affine{}, // infinity
			Commitments:   []bls12381.G1Affine{cInf},
			CommitmentPok: bls12381.G1Affine{}, // infinity
		}

		require.NoError(t, groth16_bls12381.Verify(
			proof, vk, fr_bls12381.Vector{pubX},
			backend.WithVerifierHashToFieldFunction(sha3.NewLegacyKeccak256()),
		))

		var solBuf bytes.Buffer
		require.NoError(t, vk.ExportSolidity(&solBuf))
		if !test.SolcCheck {
			return
		}

		dir := compileSolidityVerifier(t, vk)
		raw := proof.MarshalSolidity()

		require.NoError(t, solcheck.Verify(dir, solcheck.Proof{
			Backend:       backend.GROTH16,
			Curve:         ecc.BLS12_381,
			Proof:         raw,
			PublicInputs:  pubBytes,
			NbCommitments: 1,
		}))

		mutate := func(base []byte, off int, val byte) []byte {
			out := append([]byte(nil), base...)
			out[off] = val
			return out
		}
		setInfBit := func(base []byte, off int) []byte {
			require.Zero(t, base[off]&0x40, "expected valid non-infinity point at offset 0x%x", off)
			return mutate(base, off, base[off]|0x40)
		}

		// Build a transcript-consistent forged proof with unflagged all-zero
		// commitment (0^96): if decodeG1 did not reject all-zeros, Pedersen
		// pairing e(O,-sigma*G2)e(O,G2)=1 and the Groth16 pairing with
		// cHash=keccak256(0^96) would both succeed.
		buildProofWithCommitmentBytes := func(dCmt fr_bls12381.Element, pok bls12381.G1Affine, rawCmt []byte) []byte {
			hf := sha3.NewLegacyKeccak256()
			hf.Write(rawCmt)
			var ch fr_bls12381.Element
			ch.SetBytes(hf.Sum(nil))
			var lp, r, tVal fr_bls12381.Element
			lp.Mul(&pubX, &k1).Add(&lp, &k0)
			tVal.Mul(&ch, &k2)
			lp.Add(&lp, &tVal).Add(&lp, &dCmt)
			r.Mul(&alpha, &beta)
			tVal.Mul(&lp, &gamma)
			r.Add(&r, &tVal)
			p := &groth16_bls12381.Proof{
				Ar:            g1MulBLS12381(g1, r),
				Bs:            g2,
				Krs:           bls12381.G1Affine{},
				Commitments:   []bls12381.G1Affine{g1MulBLS12381(g1, dCmt)},
				CommitmentPok: pok,
			}
			out := p.MarshalSolidity()
			copy(out[0x180:0x1e0], rawCmt)
			return out
		}

		// Valid non-infinity commitment C = G1, PoK = sigma*G1 satisfies
		// e(G1, -sigma*G2)*e(sigma*G1, G2) = 1.
		one := fr_bls12381.One()
		validCmt := g1
		validPok := g1MulBLS12381(g1, sigma)
		rawValidCmtProof := buildProofWithCommitmentBytes(one, validPok, validCmt.Marshal())
		require.NoError(t, solcheck.Verify(dir, solcheck.Proof{
			Backend:       backend.GROTH16,
			Curve:         ecc.BLS12_381,
			Proof:         rawValidCmtProof,
			PublicInputs:  pubBytes,
			NbCommitments: 1,
		}))

		// Transcript-consistent flagged valid commitment: blind 0x40 masking
		// would strip the flag, pass Pedersen pairing, match cHash, and accept.
		flaggedValidCmt := setInfBit(validCmt.Marshal(), 0)
		rawFlaggedValidCmtProof := buildProofWithCommitmentBytes(one, validPok, flaggedValidCmt)

		invalidCases := []struct {
			name  string
			bytes []byte
		}{
			{"commitment=unflagged-zero", buildProofWithCommitmentBytes(fr_bls12381.Element{}, bls12381.G1Affine{}, make([]byte, 96))},
			{"commitment=flag-on-valid-point", rawFlaggedValidCmtProof},
			{"pok=unflagged-zero", mutate(raw, 0x1e0, 0x00)},
			{"pok=flag-on-valid-point", setInfBit(rawValidCmtProof, 0x1e0)},
		}
		for _, tc := range invalidCases {
			err := solcheck.Verify(dir, solcheck.Proof{
				Backend:       backend.GROTH16,
				Curve:         ecc.BLS12_381,
				Proof:         tc.bytes,
				PublicInputs:  pubBytes,
				NbCommitments: 1,
			})
			require.Error(t, err, "expected invalid proof %s to fail", tc.name)
		}
	})
}

// buildSyntheticPlonkBLS12381 builds a valid BLS12-381 PLONK VK and proof
// using a known KZG trapdoor tau, allowing deterministic testing of infinity
// points (in proof, VK, and computed linearized digest) and constLin == 0.
// If rawH2Override is non-nil (96 bytes), those raw bytes are bound into the
// zeta transcript instead of H[2].Marshal() so tests can build
// transcript-consistent forged proofs (e.g. unflagged all-zeros).
func buildSyntheticPlonkBLS12381(t *testing.T, allInfinityVK bool, rawH2Override []byte) (*plonk_bls12381.VerifyingKey, *plonk_bls12381.Proof, fr_bls12381.Vector) {
	t.Helper()

	_, _, g1, _ := bls12381.Generators()
	tauBig := big.NewInt(42)
	var tau fr_bls12381.Element
	tau.SetBigInt(tauBig)

	srs, err := kzg_bls12381.NewSRS(8, tauBig)
	require.NoError(t, err)

	domain := fft_bls12381.NewDomain(4)
	vk := &plonk_bls12381.VerifyingKey{
		Size:                        domain.Cardinality,
		SizeInv:                     domain.CardinalityInv,
		Generator:                   domain.Generator,
		NbPublicVariables:           1,
		Kzg:                         srs.Vk,
		CosetShift:                  domain.FrMultiplicativeGen,
		CommitmentConstraintIndexes: []uint64{0},
	}

	var dQl, dQr, dQm, dQo, dQk, dS0, dS1, dS2, dQcp fr_bls12381.Element
	var dL, dR, dO, dZ, dH0, dH1, dH2, dBsb fr_bls12381.Element
	if allInfinityVK {
		// All VK points, linearized digest, L, Z, H[0..2], and Bsb22Commitments[0] are infinity.
		dR.SetUint64(1)
		dO.SetUint64(1)
	} else {
		// Non-infinity VK and linearized digest, with H[2] = infinity.
		dQl.SetUint64(2)
		dQr.SetUint64(3)
		dQm.SetUint64(5)
		dQo.SetUint64(7)
		dQk.SetUint64(11)
		dS0.SetUint64(13)
		dS1.SetUint64(17)
		dS2.SetUint64(19)
		dQcp.SetUint64(23)
		dL.SetUint64(29)
		dR.SetUint64(31)
		dO.SetUint64(37)
		dBsb.SetUint64(41)
		dZ.SetUint64(43)
		dH0.SetUint64(47)
		dH1.SetUint64(53)
		// dH2 = 0 -> H[2] = O
	}

	vk.Ql = g1MulBLS12381(g1, dQl)
	vk.Qr = g1MulBLS12381(g1, dQr)
	vk.Qm = g1MulBLS12381(g1, dQm)
	vk.Qo = g1MulBLS12381(g1, dQo)
	vk.Qk = g1MulBLS12381(g1, dQk)
	vk.S = [3]kzg_bls12381.Digest{
		g1MulBLS12381(g1, dS0),
		g1MulBLS12381(g1, dS1),
		g1MulBLS12381(g1, dS2),
	}
	vk.Qcp = []kzg_bls12381.Digest{g1MulBLS12381(g1, dQcp)}

	proof := &plonk_bls12381.Proof{
		LRO: [3]kzg_bls12381.Digest{
			g1MulBLS12381(g1, dL),
			g1MulBLS12381(g1, dR),
			g1MulBLS12381(g1, dO),
		},
		Z: g1MulBLS12381(g1, dZ),
		H: [3]kzg_bls12381.Digest{
			g1MulBLS12381(g1, dH0),
			g1MulBLS12381(g1, dH1),
			g1MulBLS12381(g1, dH2),
		},
		Bsb22Commitments: []kzg_bls12381.Digest{g1MulBLS12381(g1, dBsb)},
	}

	pub := fr_bls12381.Vector{fr_bls12381.NewElement(7)}

	// Replicate Fiat-Shamir transcript from backend/plonk/bls12-381/verify.go.
	fs := fiatshamir.NewTranscript(sha256.New(), "gamma", "beta", "alpha", "zeta")
	for _, pt := range []bls12381.G1Affine{
		vk.S[0], vk.S[1], vk.S[2],
		vk.Ql, vk.Qr, vk.Qm, vk.Qo, vk.Qk, vk.Qcp[0],
	} {
		require.NoError(t, fs.Bind("gamma", pt.Marshal()))
	}
	require.NoError(t, fs.Bind("gamma", pub[0].Marshal()))
	for i := range proof.LRO {
		require.NoError(t, fs.Bind("gamma", proof.LRO[i].Marshal()))
	}
	gammaBytes, err := fs.ComputeChallenge("gamma")
	require.NoError(t, err)
	var gamma fr_bls12381.Element
	gamma.SetBytes(gammaBytes)

	betaBytes, err := fs.ComputeChallenge("beta")
	require.NoError(t, err)
	var beta fr_bls12381.Element
	beta.SetBytes(betaBytes)

	require.NoError(t, fs.Bind("alpha", proof.Bsb22Commitments[0].Marshal()))
	require.NoError(t, fs.Bind("alpha", proof.Z.Marshal()))
	alphaBytes, err := fs.ComputeChallenge("alpha")
	require.NoError(t, err)
	var alpha fr_bls12381.Element
	alpha.SetBytes(alphaBytes)

	for i := range proof.H {
		if i == 2 && rawH2Override != nil {
			require.NoError(t, fs.Bind("zeta", rawH2Override))
		} else {
			require.NoError(t, fs.Bind("zeta", proof.H[i].Marshal()))
		}
	}
	zetaBytes, err := fs.ComputeChallenge("zeta")
	require.NoError(t, err)
	var zeta fr_bls12381.Element
	zeta.SetBytes(zetaBytes)

	// Compute zh(zeta) = zeta^n - 1, L1(zeta), and PI(zeta) (including commitment).
	one := fr_bls12381.One()
	var zhZeta, lagrangeZero, tmp fr_bls12381.Element
	zhZeta.Exp(zeta, big.NewInt(int64(vk.Size))).Sub(&zhZeta, &one)
	lagrangeZero.Sub(&zeta, &one).Inverse(&lagrangeZero).Mul(&lagrangeZero, &zhZeta).Mul(&lagrangeZero, &vk.SizeInv)

	// PI_0 = pub[0] * L_0(zeta)
	var pi fr_bls12381.Element
	pi.Mul(&pub[0], &lagrangeZero)

	// Commitment contribution at index NbPublicVariables + CommitmentConstraintIndexes[0] = 1
	hashToFr := h2f_bls12381.New([]byte("BSB22-Plonk"))
	_, err = hashToFr.Write(proof.Bsb22Commitments[0].Marshal())
	require.NoError(t, err)
	var hashedCmt fr_bls12381.Element
	hashedCmt.SetBytes(hashToFr.Sum(nil))

	var wCommit, lagrangeCommit fr_bls12381.Element
	wCommit.Exp(vk.Generator, big.NewInt(int64(vk.NbPublicVariables+vk.CommitmentConstraintIndexes[0])))
	lagrangeCommit.Sub(&zeta, &wCommit).Inverse(&lagrangeCommit).
		Mul(&lagrangeCommit, &zhZeta).Mul(&lagrangeCommit, &wCommit).Mul(&lagrangeCommit, &vk.SizeInv)
	tmp.Mul(&hashedCmt, &lagrangeCommit)
	pi.Add(&pi, &tmp)

	// Choose claimed values l, r, o, s1, s2, qcp0 = 0 and solve for zu so that constLin == 0.
	var l, r, o, s1, s2, qcp0 fr_bls12381.Element
	var alphaSqL0, denom, zu fr_bls12381.Element
	alphaSqL0.Mul(&alpha, &alpha).Mul(&alphaSqL0, &lagrangeZero)
	// constLin = -(pi - alpha^2*L1 + alpha*(l+beta*s1+gamma)*(r+beta*s2+gamma)*(o+gamma)*zu) = 0
	// => zu = (alpha^2*L1 - pi) / (alpha * gamma^3)
	denom.Mul(&gamma, &gamma).Mul(&denom, &gamma).Mul(&denom, &alpha)
	zu.Sub(&alphaSqL0, &pi).Div(&zu, &denom)

	var constLin fr_bls12381.Element // 0
	proof.BatchedProof.ClaimedValues = []fr_bls12381.Element{constLin, l, r, o, s1, s2, qcp0}
	proof.ZShiftedOpening.ClaimedValue = zu

	// Compute discrete log of linearizedPolynomialDigest.
	var s1Coeff, s2Coeff, coeffZ fr_bls12381.Element
	s1Coeff.Mul(&gamma, &gamma).Mul(&s1Coeff, &beta).Mul(&s1Coeff, &alpha).Mul(&s1Coeff, &zu)
	// s2Coeff = -alpha*(beta*zeta+gamma)*(beta*u*zeta+gamma)*(beta*u^2*zeta+gamma)
	var f0, f1, f2 fr_bls12381.Element
	f0.Mul(&beta, &zeta).Add(&f0, &gamma)
	f1.Mul(&beta, &vk.CosetShift).Mul(&f1, &zeta).Add(&f1, &gamma)
	f2.Mul(&beta, &vk.CosetShift).Mul(&f2, &vk.CosetShift).Mul(&f2, &zeta).Add(&f2, &gamma)
	s2Coeff.Mul(&f0, &f1).Mul(&s2Coeff, &f2).Mul(&s2Coeff, &alpha).Neg(&s2Coeff)
	coeffZ.Add(&alphaSqL0, &s2Coeff)

	var zetaNPlus2, zetaNPlus2Sq, zhNeg, cH1, cH2 fr_bls12381.Element
	zetaNPlus2.Exp(zeta, big.NewInt(int64(vk.Size)+2))
	zetaNPlus2Sq.Mul(&zetaNPlus2, &zetaNPlus2)
	zhNeg.Neg(&zhZeta)
	cH1.Mul(&zetaNPlus2, &zhNeg)
	cH2.Mul(&zetaNPlus2Sq, &zhNeg)

	// dLin = qcp0*dBsb + l*dQl + r*dQr + l*r*dQm + o*dQo + 1*dQk + s1Coeff*dS2 + coeffZ*dZ + zhNeg*dH0 + cH1*dH1 + cH2*dH2
	var dLin fr_bls12381.Element
	dLin.Set(&dQk)
	tmp.Mul(&s1Coeff, &dS2)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&coeffZ, &dZ)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&zhNeg, &dH0)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&cH1, &dH1)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&cH2, &dH2)
	dLin.Add(&dLin, &tmp)

	linDigest := g1MulBLS12381(g1, dLin)
	if allInfinityVK {
		require.True(t, linDigest.IsInfinity(), "expected linearized polynomial digest to be infinity")
	} else {
		require.False(t, linDigest.IsInfinity(), "expected non-infinity linearized polynomial digest")
	}

	// Derive gammaKZG identically to kzg.FoldProof (digests = [lin, L, R, O, S1, S2, Qcp0], dataTranscript = zu).
	digests := []kzg_bls12381.Digest{
		linDigest,
		proof.LRO[0], proof.LRO[1], proof.LRO[2],
		vk.S[0], vk.S[1], vk.Qcp[0],
	}
	digestLogs := []fr_bls12381.Element{dLin, dL, dR, dO, dS0, dS1, dQcp}

	fsKZG := fiatshamir.NewTranscript(sha256.New(), "gamma")
	require.NoError(t, fsKZG.Bind("gamma", zeta.Marshal()))
	for i := range digests {
		require.NoError(t, fsKZG.Bind("gamma", digests[i].Marshal()))
	}
	for i := range proof.BatchedProof.ClaimedValues {
		require.NoError(t, fsKZG.Bind("gamma", proof.BatchedProof.ClaimedValues[i].Marshal()))
	}
	require.NoError(t, fsKZG.Bind("gamma", zu.Marshal()))
	gammaKZGBytes, err := fsKZG.ComputeChallenge("gamma")
	require.NoError(t, err)
	var gammaKZG fr_bls12381.Element
	gammaKZG.SetBytes(gammaKZGBytes)

	// Fold digest log and claimed value with powers of gammaKZG:
	// sum_i gammaKZG^i * digestLogs[i], sum_i gammaKZG^i * claimedValues[i].
	var foldedD, foldedV, gPow fr_bls12381.Element
	gPow.SetOne()
	for i := range digests {
		tmp.Mul(&gPow, &digestLogs[i])
		foldedD.Add(&foldedD, &tmp)
		tmp.Mul(&gPow, &proof.BatchedProof.ClaimedValues[i])
		foldedV.Add(&foldedV, &tmp)
		gPow.Mul(&gPow, &gammaKZG)
	}

	// H_zeta = ((foldedD - foldedV) / (tau - zeta)) * G1
	var hZetaScalar, tauMinusZeta fr_bls12381.Element
	tauMinusZeta.Sub(&tau, &zeta)
	hZetaScalar.Sub(&foldedD, &foldedV).Div(&hZetaScalar, &tauMinusZeta)
	proof.BatchedProof.H = g1MulBLS12381(g1, hZetaScalar)

	// H_{omega*zeta} = ((dZ - zu) / (tau - omega*zeta)) * G1
	var shiftedZeta, tauMinusShifted, hShiftedScalar fr_bls12381.Element
	shiftedZeta.Mul(&zeta, &vk.Generator)
	tauMinusShifted.Sub(&tau, &shiftedZeta)
	hShiftedScalar.Sub(&dZ, &zu).Div(&hShiftedScalar, &tauMinusShifted)
	proof.ZShiftedOpening.H = g1MulBLS12381(g1, hShiftedScalar)

	return vk, proof, pub
}

// TestPlonkBLS12381InfinityAndTranscriptParity covers:
//   - canonical 0x40 || 0^95 infinity decoding in store_point_calldata and
//     rejection of unflagged 0^96 and 0x40 || nonzero payloads,
//   - compute_gamma_kzg 0x40 infinity fixups for VK points (S1, S2, Qcp) and
//     runtime linearized polynomial digest,
//   - compute_opening_linearised_polynomial canonicalizing negation of zero.
func TestPlonkBLS12381InfinityAndTranscriptParity(t *testing.T) {
	for _, tc := range []struct {
		name          string
		allInfinityVK bool
	}{
		{"infinity-vk-lin-proof-and-zero-constlin", true},
		{"non-infinity-vk-zero-constlin-and-infinity-H2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vk, proof, pub := buildSyntheticPlonkBLS12381(t, tc.allInfinityVK, nil)
			require.NoError(t, plonk_bls12381.Verify(proof, vk, pub))

			var solBuf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&solBuf))
			if !test.SolcCheck {
				return
			}

			dir := compileSolidityVerifier(t, vk)
			raw := proof.MarshalSolidity()
			pubBytes := pub[0].Marshal()

			require.NoError(t, solcheck.Verify(dir, solcheck.Proof{
				Backend:      backend.PLONK,
				Curve:        ecc.BLS12_381,
				Proof:        raw,
				PublicInputs: pubBytes,
			}))

			mutate := func(base []byte, off int, val byte) []byte {
				out := append([]byte(nil), base...)
				out[off] = val
				return out
			}
			setInfBit := func(base []byte, off int) []byte {
				require.Zero(t, base[off]&0x40, "expected valid non-infinity point at offset 0x%x", off)
				return mutate(base, off, base[off]|0x40)
			}

			if tc.allInfinityVK {
				// L_COM is at offset 0x00, BatchedProof.H at 0x360, ZShiftedOpening.H at 0x3c0,
				// and Bsb22Commitments[0] at the end (offset 0x440).
				// Checking for "error ec operation" distinguishes store_point_calldata's
				// revert from a Fiat-Shamir mismatch returning false. Setting 0x40 on the
				// valid non-infinity opening proofs (which only enter the batching challenge
				// random) catches blind 0x40 masking, which would recover the valid points
				// and pass verification.
				bsbOff := len(raw) - 0x60
				for _, bad := range []struct {
					name  string
					bytes []byte
				}{
					{"L=unflagged-zero", mutate(raw, 0x00, 0x00)},
					{"Bsb=unflagged-zero", mutate(raw, bsbOff, 0x00)},
					{"BatchOpening=flag-on-valid-point", setInfBit(raw, 0x360)},
					{"ShiftedOpening=flag-on-valid-point", setInfBit(raw, 0x3c0)},
				} {
					err := solcheck.Verify(dir, solcheck.Proof{
						Backend:      backend.PLONK,
						Curve:        ecc.BLS12_381,
						Proof:        bad.bytes,
						PublicInputs: pubBytes,
					})
					require.ErrorContains(t, err, "error ec operation", "expected %s to revert in store_point_calldata", bad.name)
				}
			} else {
				// Layout: L(0x00), R(0x60), O(0xc0), H0(0x120), H1(0x180), H2(0x1e0).
				// Build a transcript-consistent proof whose zeta transcript hashes
				// unflagged 0^96 for H[2]: without the all-zeros guard in
				// store_point_calldata, the contract would accept this forged proof.
				h2Off := 0x1e0
				require.Equal(t, byte(0x40), raw[h2Off], "expected H[2] at offset 0x1e0 to start with 0x40")

				_, forgedH2Proof, _ := buildSyntheticPlonkBLS12381(t, false, make([]byte, 96))
				forgedRaw := forgedH2Proof.MarshalSolidity()
				forgedRaw[h2Off] = 0x00

				for _, bad := range []struct {
					name  string
					bytes []byte
				}{
					{"H2=transcript-consistent-unflagged-zero", forgedRaw},
					{"BatchOpening=flag-on-valid-point", setInfBit(raw, 0x360)},
					{"ShiftedOpening=flag-on-valid-point", setInfBit(raw, 0x3c0)},
				} {
					err := solcheck.Verify(dir, solcheck.Proof{
						Backend:      backend.PLONK,
						Curve:        ecc.BLS12_381,
						Proof:        bad.bytes,
						PublicInputs: pubBytes,
					})
					require.ErrorContains(t, err, "error ec operation", "expected %s to revert in store_point_calldata", bad.name)
				}
			}
		})
	}
}

// TestPlonkBN254ZeroOpeningLinearisedPolynomial verifies the sibling fix in
// BN254 PLONK where compute_opening_linearised_polynomial must canonicalize
// negation of zero to 0 rather than R_MOD.
func TestPlonkBN254ZeroOpeningLinearisedPolynomial(t *testing.T) {
	_, _, g1, _ := bn254.Generators()
	tauBig := big.NewInt(42)
	var tau fr_bn254.Element
	tau.SetBigInt(tauBig)

	srs, err := kzg_bn254.NewSRS(8, tauBig)
	require.NoError(t, err)

	domain := fft_bn254.NewDomain(4)
	vk := &plonk_bn254.VerifyingKey{
		Size:              domain.Cardinality,
		SizeInv:           domain.CardinalityInv,
		Generator:         domain.Generator,
		NbPublicVariables: 1,
		Kzg:               srs.Vk,
		CosetShift:        domain.FrMultiplicativeGen,
	}

	dQl := fr_bn254.NewElement(2)
	dQr := fr_bn254.NewElement(3)
	dQm := fr_bn254.NewElement(5)
	dQo := fr_bn254.NewElement(7)
	dQk := fr_bn254.NewElement(11)
	dS0 := fr_bn254.NewElement(13)
	dS1 := fr_bn254.NewElement(17)
	dS2 := fr_bn254.NewElement(19)
	dL := fr_bn254.NewElement(29)
	dR := fr_bn254.NewElement(31)
	dO := fr_bn254.NewElement(37)
	dZ := fr_bn254.NewElement(43)
	dH0 := fr_bn254.NewElement(47)
	dH1 := fr_bn254.NewElement(53)
	dH2 := fr_bn254.NewElement(59)

	vk.Ql = g1MulBN254(g1, dQl)
	vk.Qr = g1MulBN254(g1, dQr)
	vk.Qm = g1MulBN254(g1, dQm)
	vk.Qo = g1MulBN254(g1, dQo)
	vk.Qk = g1MulBN254(g1, dQk)
	vk.S = [3]kzg_bn254.Digest{
		g1MulBN254(g1, dS0),
		g1MulBN254(g1, dS1),
		g1MulBN254(g1, dS2),
	}

	proof := &plonk_bn254.Proof{
		LRO: [3]kzg_bn254.Digest{g1MulBN254(g1, dL), g1MulBN254(g1, dR), g1MulBN254(g1, dO)},
		Z:   g1MulBN254(g1, dZ),
		H:   [3]kzg_bn254.Digest{g1MulBN254(g1, dH0), g1MulBN254(g1, dH1), g1MulBN254(g1, dH2)},
	}
	pub := fr_bn254.Vector{fr_bn254.NewElement(7)}

	fs := fiatshamir.NewTranscript(sha256.New(), "gamma", "beta", "alpha", "zeta")
	for _, pt := range []bn254.G1Affine{
		vk.S[0], vk.S[1], vk.S[2],
		vk.Ql, vk.Qr, vk.Qm, vk.Qo, vk.Qk,
	} {
		require.NoError(t, fs.Bind("gamma", pt.Marshal()))
	}
	require.NoError(t, fs.Bind("gamma", pub[0].Marshal()))
	for i := range proof.LRO {
		require.NoError(t, fs.Bind("gamma", proof.LRO[i].Marshal()))
	}
	gammaBytes, err := fs.ComputeChallenge("gamma")
	require.NoError(t, err)
	var gamma fr_bn254.Element
	gamma.SetBytes(gammaBytes)

	betaBytes, err := fs.ComputeChallenge("beta")
	require.NoError(t, err)
	var beta fr_bn254.Element
	beta.SetBytes(betaBytes)

	require.NoError(t, fs.Bind("alpha", proof.Z.Marshal()))
	alphaBytes, err := fs.ComputeChallenge("alpha")
	require.NoError(t, err)
	var alpha fr_bn254.Element
	alpha.SetBytes(alphaBytes)

	for i := range proof.H {
		require.NoError(t, fs.Bind("zeta", proof.H[i].Marshal()))
	}
	zetaBytes, err := fs.ComputeChallenge("zeta")
	require.NoError(t, err)
	var zeta fr_bn254.Element
	zeta.SetBytes(zetaBytes)

	one := fr_bn254.One()
	var zhZeta, lagrangeZero, pi, alphaSqL0, denom, zu, tmp fr_bn254.Element
	zhZeta.Exp(zeta, big.NewInt(int64(vk.Size))).Sub(&zhZeta, &one)
	lagrangeZero.Sub(&zeta, &one).Inverse(&lagrangeZero).Mul(&lagrangeZero, &zhZeta).Mul(&lagrangeZero, &vk.SizeInv)
	pi.Mul(&pub[0], &lagrangeZero)
	alphaSqL0.Mul(&alpha, &alpha).Mul(&alphaSqL0, &lagrangeZero)
	denom.Mul(&gamma, &gamma).Mul(&denom, &gamma).Mul(&denom, &alpha)
	zu.Sub(&alphaSqL0, &pi).Div(&zu, &denom)

	var zero fr_bn254.Element
	proof.BatchedProof.ClaimedValues = []fr_bn254.Element{zero, zero, zero, zero, zero, zero}
	proof.ZShiftedOpening.ClaimedValue = zu

	var s1Coeff, s2Coeff, coeffZ, f0, f1, f2 fr_bn254.Element
	s1Coeff.Mul(&gamma, &gamma).Mul(&s1Coeff, &beta).Mul(&s1Coeff, &alpha).Mul(&s1Coeff, &zu)
	f0.Mul(&beta, &zeta).Add(&f0, &gamma)
	f1.Mul(&beta, &vk.CosetShift).Mul(&f1, &zeta).Add(&f1, &gamma)
	f2.Mul(&beta, &vk.CosetShift).Mul(&f2, &vk.CosetShift).Mul(&f2, &zeta).Add(&f2, &gamma)
	s2Coeff.Mul(&f0, &f1).Mul(&s2Coeff, &f2).Mul(&s2Coeff, &alpha).Neg(&s2Coeff)
	coeffZ.Add(&alphaSqL0, &s2Coeff)

	var zetaNPlus2, zetaNPlus2Sq, zhNeg, cH1, cH2, dLin fr_bn254.Element
	zetaNPlus2.Exp(zeta, big.NewInt(int64(vk.Size)+2))
	zetaNPlus2Sq.Mul(&zetaNPlus2, &zetaNPlus2)
	zhNeg.Neg(&zhZeta)
	cH1.Mul(&zetaNPlus2, &zhNeg)
	cH2.Mul(&zetaNPlus2Sq, &zhNeg)

	dLin.Set(&dQk)
	tmp.Mul(&s1Coeff, &dS2)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&coeffZ, &dZ)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&zhNeg, &dH0)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&cH1, &dH1)
	dLin.Add(&dLin, &tmp)
	tmp.Mul(&cH2, &dH2)
	dLin.Add(&dLin, &tmp)

	digests := []kzg_bn254.Digest{
		g1MulBN254(g1, dLin),
		proof.LRO[0], proof.LRO[1], proof.LRO[2],
		vk.S[0], vk.S[1],
	}
	digestLogs := []fr_bn254.Element{dLin, dL, dR, dO, dS0, dS1}

	fsKZG := fiatshamir.NewTranscript(sha256.New(), "gamma")
	require.NoError(t, fsKZG.Bind("gamma", zeta.Marshal()))
	for i := range digests {
		require.NoError(t, fsKZG.Bind("gamma", digests[i].Marshal()))
	}
	for i := range proof.BatchedProof.ClaimedValues {
		require.NoError(t, fsKZG.Bind("gamma", proof.BatchedProof.ClaimedValues[i].Marshal()))
	}
	require.NoError(t, fsKZG.Bind("gamma", zu.Marshal()))
	gammaKZGBytes, err := fsKZG.ComputeChallenge("gamma")
	require.NoError(t, err)
	var gammaKZG fr_bn254.Element
	gammaKZG.SetBytes(gammaKZGBytes)

	var foldedD, foldedV, gPow fr_bn254.Element
	gPow.SetOne()
	for i := range digests {
		tmp.Mul(&gPow, &digestLogs[i])
		foldedD.Add(&foldedD, &tmp)
		tmp.Mul(&gPow, &proof.BatchedProof.ClaimedValues[i])
		foldedV.Add(&foldedV, &tmp)
		gPow.Mul(&gPow, &gammaKZG)
	}

	var hZetaScalar, tauMinusZeta, shiftedZeta, tauMinusShifted, hShiftedScalar fr_bn254.Element
	tauMinusZeta.Sub(&tau, &zeta)
	hZetaScalar.Sub(&foldedD, &foldedV).Div(&hZetaScalar, &tauMinusZeta)
	proof.BatchedProof.H = g1MulBN254(g1, hZetaScalar)

	shiftedZeta.Mul(&zeta, &vk.Generator)
	tauMinusShifted.Sub(&tau, &shiftedZeta)
	hShiftedScalar.Sub(&dZ, &zu).Div(&hShiftedScalar, &tauMinusShifted)
	proof.ZShiftedOpening.H = g1MulBN254(g1, hShiftedScalar)

	require.NoError(t, plonk_bn254.Verify(proof, vk, pub))

	var solBuf bytes.Buffer
	require.NoError(t, vk.ExportSolidity(&solBuf))
	if !test.SolcCheck {
		return
	}

	dir := compileSolidityVerifier(t, vk)
	require.NoError(t, solcheck.Verify(dir, solcheck.Proof{
		Backend:      backend.PLONK,
		Curve:        ecc.BN254,
		Proof:        proof.MarshalSolidity(),
		PublicInputs: pub[0].Marshal(),
	}))
}

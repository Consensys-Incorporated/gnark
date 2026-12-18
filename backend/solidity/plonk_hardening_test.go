package solidity_test

import (
	"bytes"
	"fmt"
	"io"
	"math/big"
	"os"
	"testing"

	fft_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	kzg_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	fft_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	plonk_bls12381 "github.com/consensys/gnark/backend/plonk/bls12-381"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/stretchr/testify/require"
)

func validPlonkBLS12381VK(size uint64) *plonk_bls12381.VerifyingKey {
	d := fft_bls12381.NewDomain(size)
	vk := &plonk_bls12381.VerifyingKey{
		Size:      size,
		Generator: d.Generator,
	}
	vk.SizeInv.SetUint64(size).Inverse(&vk.SizeInv)
	return vk
}

func validPlonkBN254VK(size uint64) *plonk_bn254.VerifyingKey {
	d := fft_bn254.NewDomain(size)
	vk := &plonk_bn254.VerifyingKey{
		Size:      size,
		Generator: d.Generator,
	}
	vk.SizeInv.SetUint64(size).Inverse(&vk.SizeInv)
	return vk
}

func TestPlonkExportSolidityVKValidation(t *testing.T) {
	t.Run("bls12-381", func(t *testing.T) {
		// Valid domain sizes (powers of two >= 2)
		for _, sz := range []uint64{2, 4, 16} {
			vk := validPlonkBLS12381VK(sz)
			var buf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&buf), "size=%d", sz)
		}

		checkInvalid := func(name string, vk *plonk_bls12381.VerifyingKey) {
			t.Run(name, func(t *testing.T) {
				var buf bytes.Buffer
				require.Error(t, vk.ExportSolidity(&buf))
				require.Empty(t, buf.Bytes(), "should not write output on validation error")
				require.Error(t, plonk_bls12381.Verify(&plonk_bls12381.Proof{}, vk, nil))
			})
		}

		// Invalid domain sizes (0, 1, non-power-of-two)
		for _, sz := range []uint64{0, 1, 3, 5, 6, 12} {
			vk := validPlonkBLS12381VK(4)
			vk.Size = sz
			checkInvalid(fmt.Sprintf("size=%d", sz), vk)
		}

		// Mismatched SizeInv
		vkZeroInv := validPlonkBLS12381VK(4)
		vkZeroInv.SizeInv.SetZero()
		checkInvalid("zero-size-inv", vkZeroInv)

		vkWrongInv := validPlonkBLS12381VK(4)
		vkWrongInv.SizeInv.SetUint64(8).Inverse(&vkWrongInv.SizeInv)
		checkInvalid("wrong-size-inv", vkWrongInv)

		// Mismatched Generator (zero, one, lower order, higher order)
		vkZeroGen := validPlonkBLS12381VK(4)
		vkZeroGen.Generator.SetZero()
		checkInvalid("zero-generator", vkZeroGen)

		vkOneGen := validPlonkBLS12381VK(4)
		vkOneGen.Generator.SetOne()
		checkInvalid("one-generator", vkOneGen)

		vkHalfOrderGen := validPlonkBLS12381VK(4)
		vkHalfOrderGen.Generator = fft_bls12381.NewDomain(2).Generator
		checkInvalid("lower-order-generator", vkHalfOrderGen)

		vkHigherOrderGen := validPlonkBLS12381VK(4)
		vkHigherOrderGen.Generator = fft_bls12381.NewDomain(16).Generator
		checkInvalid("higher-order-generator", vkHigherOrderGen)

		// Mismatched CommitmentConstraintIndexes vs Qcp lengths
		vkMoreIdx := validPlonkBLS12381VK(4)
		vkMoreIdx.CommitmentConstraintIndexes = []uint64{0}
		checkInvalid("more-commitment-indexes", vkMoreIdx)

		vkMoreQcp := validPlonkBLS12381VK(4)
		vkMoreQcp.Qcp = make([]kzg_bls12381.Digest, 1)
		checkInvalid("more-qcp", vkMoreQcp)
	})

	t.Run("bn254", func(t *testing.T) {
		// Valid domain sizes (powers of two >= 2)
		for _, sz := range []uint64{2, 4, 16} {
			vk := validPlonkBN254VK(sz)
			var buf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&buf), "size=%d", sz)
		}

		checkInvalid := func(name string, vk *plonk_bn254.VerifyingKey) {
			t.Run(name, func(t *testing.T) {
				var buf bytes.Buffer
				require.Error(t, vk.ExportSolidity(&buf))
				require.Empty(t, buf.Bytes(), "should not write output on validation error")
				require.Error(t, plonk_bn254.Verify(&plonk_bn254.Proof{}, vk, nil))
			})
		}

		// Invalid domain sizes (0, 1, non-power-of-two)
		for _, sz := range []uint64{0, 1, 3, 5, 6, 12} {
			vk := validPlonkBN254VK(4)
			vk.Size = sz
			checkInvalid(fmt.Sprintf("size=%d", sz), vk)
		}

		// Mismatched SizeInv
		vkZeroInv := validPlonkBN254VK(4)
		vkZeroInv.SizeInv.SetZero()
		checkInvalid("zero-size-inv", vkZeroInv)

		vkWrongInv := validPlonkBN254VK(4)
		vkWrongInv.SizeInv.SetUint64(8).Inverse(&vkWrongInv.SizeInv)
		checkInvalid("wrong-size-inv", vkWrongInv)

		// Mismatched Generator (zero, one, lower order, higher order)
		vkZeroGen := validPlonkBN254VK(4)
		vkZeroGen.Generator.SetZero()
		checkInvalid("zero-generator", vkZeroGen)

		vkOneGen := validPlonkBN254VK(4)
		vkOneGen.Generator.SetOne()
		checkInvalid("one-generator", vkOneGen)

		vkHalfOrderGen := validPlonkBN254VK(4)
		vkHalfOrderGen.Generator = fft_bn254.NewDomain(2).Generator
		checkInvalid("lower-order-generator", vkHalfOrderGen)

		vkHigherOrderGen := validPlonkBN254VK(4)
		vkHigherOrderGen.Generator = fft_bn254.NewDomain(16).Generator
		checkInvalid("higher-order-generator", vkHigherOrderGen)

		// Mismatched CommitmentConstraintIndexes vs Qcp lengths
		vkMoreIdx := validPlonkBN254VK(4)
		vkMoreIdx.CommitmentConstraintIndexes = []uint64{0}
		checkInvalid("more-commitment-indexes", vkMoreIdx)

		vkMoreQcp := validPlonkBN254VK(4)
		vkMoreQcp.Qcp = make([]kzg_bn254.Digest, 1)
		checkInvalid("more-qcp", vkMoreQcp)
	})
}

func readFixtureVK(path string, vk io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = vk.ReadFrom(f)
	return err
}

func TestSolidityDefaultPragmaVersion(t *testing.T) {
	checkPragma := func(t *testing.T, name string, vk solidity.VerifyingKey, wantDefault string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			var defBuf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&defBuf))
			require.Contains(t, defBuf.String(), "pragma solidity "+wantDefault+";")

			var customBuf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&customBuf, solidity.WithPragmaVersion("^0.8.28")))
			require.Contains(t, customBuf.String(), "pragma solidity ^0.8.28;")
			require.NotContains(t, customBuf.String(), "pragma solidity "+wantDefault+";")

			// A custom ExportOption setting PragmaVersion directly must also win over curve defaults.
			var directBuf bytes.Buffer
			directOpt := func(cfg *solidity.ExportConfig) error {
				cfg.PragmaVersion = "0.8.30"
				return nil
			}
			require.NoError(t, vk.ExportSolidity(&directBuf, directOpt))
			require.Contains(t, directBuf.String(), "pragma solidity 0.8.30;")
			require.NotContains(t, directBuf.String(), "pragma solidity "+wantDefault+";")
		})
	}

	// Load fixture VKs from testdata for realistic Groth16 and PLONK contracts.
	g16BNVK := &groth16_bn254.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_groth16_bn254_nocommit.vk", g16BNVK))
	g16BLSVK := &groth16_bls12381.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_groth16_bls12381_nocommit.vk", g16BLSVK))
	plonkBNVK := &plonk_bn254.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_plonk_bn254_nocommit.vk", plonkBNVK))
	plonkBLSVK := &plonk_bls12381.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_plonk_bls12381_nocommit.vk", plonkBLSVK))

	checkPragma(t, "groth16/bn254", g16BNVK, solidity.DefaultPragmaVersion)
	checkPragma(t, "groth16/bls12-381", g16BLSVK, solidity.DefaultBLS12381PragmaVersion)
	checkPragma(t, "plonk/bn254", plonkBNVK, solidity.DefaultPragmaVersion)
	checkPragma(t, "plonk/bls12-381", plonkBLSVK, solidity.DefaultBLS12381PragmaVersion)
}

func TestPlonkExportHygiene(t *testing.T) {
	plonkBLSVK := &plonk_bls12381.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_plonk_bls12381_commit.vk", plonkBLSVK))
	var blsBuf bytes.Buffer
	require.NoError(t, plonkBLSVK.ExportSolidity(&blsBuf))
	blsSrc := blsBuf.String()
	require.NotContains(t, blsSrc, "STATE_FOLDED_H")
	require.NotContains(t, blsSrc, "STATE_CHECK_VAR")
	require.NotContains(t, blsSrc, "VK_INDEX_COMMIT_API_")
	require.Contains(t, blsSrc, "VK_OMEGA_COMMIT_API_0")
	require.Contains(t, blsSrc, `mstore(add(ptError, 0x24), 0xd)`)

	plonkBNVK := &plonk_bn254.VerifyingKey{}
	require.NoError(t, readFixtureVK("testdata/blank_plonk_bn254_commit.vk", plonkBNVK))
	var bnBuf bytes.Buffer
	require.NoError(t, plonkBNVK.ExportSolidity(&bnBuf))
	bnSrc := bnBuf.String()
	require.NotContains(t, bnSrc, "STATE_CHECK_VAR")
	require.NotContains(t, bnSrc, "VK_INDEX_COMMIT_API_")
	require.Contains(t, bnSrc, "VK_OMEGA_COMMIT_API_0")
	require.Contains(t, bnSrc, `mstore(add(ptError, 0x24), 0xd)`)
}

func TestPlonkMultipleCommitmentsPrecomputedOmega(t *testing.T) {
	const (
		domainSize uint64 = 16
		nbPubVars  uint64 = 3
		commitIdx0 uint64 = 2
		commitIdx1 uint64 = 7
	)

	t.Run("bls12-381", func(t *testing.T) {
		vk := validPlonkBLS12381VK(domainSize)
		vk.NbPublicVariables = nbPubVars
		vk.CommitmentConstraintIndexes = []uint64{commitIdx0, commitIdx1}
		vk.Qcp = make([]kzg_bls12381.Digest, 2)

		var buf bytes.Buffer
		require.NoError(t, vk.ExportSolidity(&buf))
		src := buf.String()

		want0, want1 := vk.Generator, vk.Generator
		want0.Exp(want0, new(big.Int).SetUint64(nbPubVars+commitIdx0))
		want1.Exp(want1, new(big.Int).SetUint64(nbPubVars+commitIdx1))
		require.False(t, want0.Equal(&want1))

		b0, b1 := new(big.Int), new(big.Int)
		want0.BigInt(b0)
		want1.BigInt(b1)

		require.Contains(t, src, fmt.Sprintf("uint256 private constant VK_OMEGA_COMMIT_API_0 = %s;", b0.String()))
		require.Contains(t, src, fmt.Sprintf("uint256 private constant VK_OMEGA_COMMIT_API_1 = %s;", b1.String()))
		require.Contains(t, src, "compute_ith_lagrange_at_z(z, zpnmo, VK_OMEGA_COMMIT_API_0, mPtr)")
		require.Contains(t, src, "compute_ith_lagrange_at_z(z, zpnmo, VK_OMEGA_COMMIT_API_1, mPtr)")
		require.NotContains(t, src, "VK_INDEX_COMMIT_API_")
	})

	t.Run("bn254", func(t *testing.T) {
		vk := validPlonkBN254VK(domainSize)
		vk.NbPublicVariables = nbPubVars
		vk.CommitmentConstraintIndexes = []uint64{commitIdx0, commitIdx1}
		vk.Qcp = make([]kzg_bn254.Digest, 2)

		var buf bytes.Buffer
		require.NoError(t, vk.ExportSolidity(&buf))
		src := buf.String()

		want0, want1 := vk.Generator, vk.Generator
		want0.Exp(want0, new(big.Int).SetUint64(nbPubVars+commitIdx0))
		want1.Exp(want1, new(big.Int).SetUint64(nbPubVars+commitIdx1))
		require.False(t, want0.Equal(&want1))

		b0, b1 := new(big.Int), new(big.Int)
		want0.BigInt(b0)
		want1.BigInt(b1)

		require.Contains(t, src, fmt.Sprintf("uint256 private constant VK_OMEGA_COMMIT_API_0 = %s;", b0.String()))
		require.Contains(t, src, fmt.Sprintf("uint256 private constant VK_OMEGA_COMMIT_API_1 = %s;", b1.String()))
		require.Contains(t, src, "compute_ith_lagrange_at_z(z, zpnmo, VK_OMEGA_COMMIT_API_0, mPtr)")
		require.Contains(t, src, "compute_ith_lagrange_at_z(z, zpnmo, VK_OMEGA_COMMIT_API_1, mPtr)")
		require.NotContains(t, src, "VK_INDEX_COMMIT_API_")
	})
}

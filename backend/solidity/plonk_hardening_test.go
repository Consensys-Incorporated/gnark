package solidity_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	kzg_bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	kzg_bn254 "github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"github.com/consensys/gnark/backend"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	plonk_bls12381 "github.com/consensys/gnark/backend/plonk/bls12-381"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
	"github.com/stretchr/testify/require"
)

func TestPlonkExportSolidityVKValidation(t *testing.T) {
	t.Run("bls12-381", func(t *testing.T) {
		validVK := func() *plonk_bls12381.VerifyingKey {
			return &plonk_bls12381.VerifyingKey{Size: 4}
		}

		// Valid domain sizes (powers of two >= 2)
		for _, sz := range []uint64{2, 4, 16} {
			vk := validVK()
			vk.Size = sz
			var buf bytes.Buffer
			require.NoError(t, vk.ExportSolidity(&buf), "size=%d", sz)
		}

		// Invalid domain sizes (0, 1, non-power-of-two)
		for _, sz := range []uint64{0, 1, 3, 5, 6, 12} {
			vk := validVK()
			vk.Size = sz
			var buf bytes.Buffer
			err := vk.ExportSolidity(&buf)
			require.Error(t, err, "size=%d", sz)
			require.Empty(t, buf.Bytes(), "should not write output on validation error")
		}

		// Mismatched CommitmentConstraintIndexes vs Qcp lengths
		vkMoreIdx := validVK()
		vkMoreIdx.CommitmentConstraintIndexes = []uint64{0}
		var buf bytes.Buffer
		require.Error(t, vkMoreIdx.ExportSolidity(&buf))
		require.Empty(t, buf.Bytes())

		vkMoreQcp := validVK()
		vkMoreQcp.Qcp = make([]kzg_bls12381.Digest, 1)
		buf.Reset()
		require.Error(t, vkMoreQcp.ExportSolidity(&buf))
		require.Empty(t, buf.Bytes())
	})

	t.Run("bn254", func(t *testing.T) {
		validVK := func() *plonk_bn254.VerifyingKey {
			return &plonk_bn254.VerifyingKey{Size: 4}
		}

		for _, sz := range []uint64{0, 1, 3, 6} {
			vk := validVK()
			vk.Size = sz
			var buf bytes.Buffer
			err := vk.ExportSolidity(&buf)
			require.Error(t, err, "size=%d", sz)
			require.Empty(t, buf.Bytes())
		}

		vkMoreIdx := validVK()
		vkMoreIdx.CommitmentConstraintIndexes = []uint64{0}
		var buf bytes.Buffer
		require.Error(t, vkMoreIdx.ExportSolidity(&buf))
		require.Empty(t, buf.Bytes())

		vkMoreQcp := validVK()
		vkMoreQcp.Qcp = make([]kzg_bn254.Digest, 1)
		buf.Reset()
		require.Error(t, vkMoreQcp.ExportSolidity(&buf))
		require.Empty(t, buf.Bytes())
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
	require.False(t, strings.Contains(blsSrc, `mstore(add(ptError, 0x24), 0xc)`+"\n"+`        mstore(add(ptError, 0x44), "error mod exp")`))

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

type twoCommitmentCircuit struct {
	A, B   frontend.Variable
	Public frontend.Variable `gnark:",public"`
}

func (c *twoCommitmentCircuit) Define(api frontend.API) error {
	res := api.Mul(c.A, c.B)
	api.AssertIsEqual(res, c.Public)
	cmter, ok := api.(frontend.Committer)
	if !ok {
		return fmt.Errorf("api does not support commitment")
	}
	c1, err := cmter.Commit(c.A)
	if err != nil {
		return err
	}
	c2, err := cmter.Commit(c.B, c1)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(c1, c2)
	return nil
}

func TestPlonkMultipleCommitmentsPrecomputedOmega(t *testing.T) {
	assert := test.NewAssert(t)
	assert.CheckCircuit(
		&twoCommitmentCircuit{},
		test.WithValidAssignment(&twoCommitmentCircuit{A: 3, B: 5, Public: 15}),
		test.WithBackends(backend.PLONK),
		test.WithCurves(ecc.BN254, ecc.BLS12_381),
		test.WithSolidityExportOptions(),
	)
}

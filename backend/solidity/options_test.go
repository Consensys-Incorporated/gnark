package solidity_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/solidity"
	"github.com/consensys/gnark/test"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/sha3"
)

func TestSortedImports(t *testing.T) {
	cfg, err := solidity.NewExportConfig(
		solidity.WithImport(strings.NewReader(`import { B } from "b.sol";`)),
		solidity.WithImport(strings.NewReader(`import { A } from "a.sol";`)),
		solidity.WithImport(strings.NewReader(`import { C } from "c.sol";`)),
	)
	if err != nil {
		t.Fatal(err)
	}
	imports := cfg.SortedImports()
	if len(imports) != 3 {
		t.Fatalf("expected 3 imports, got %d", len(imports))
	}
	if imports[0] != `import { A } from "a.sol";` {
		t.Errorf("expected first import to be A, got %s", imports[0])
	}
	if imports[1] != `import { B } from "b.sol";` {
		t.Errorf("expected second import to be B, got %s", imports[1])
	}
	if imports[2] != `import { C } from "c.sol";` {
		t.Errorf("expected third import to be C, got %s", imports[2])
	}
}

func TestInterfaceDeclaration(t *testing.T) {
	tests := []struct {
		name       string
		interfaces []string
		expected   string
	}{
		{
			name:       "no interfaces",
			interfaces: nil,
			expected:   "",
		},
		{
			name:       "single interface",
			interfaces: []string{"IVerifier"},
			expected:   " is IVerifier",
		},
		{
			name:       "multiple interfaces",
			interfaces: []string{"IVerifier", "IPlonk"},
			expected:   " is IVerifier, IPlonk",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := make([]solidity.ExportOption, 0, len(tt.interfaces))
			for _, iface := range tt.interfaces {
				opts = append(opts, solidity.WithInterface(strings.NewReader(iface)))
			}
			cfg, err := solidity.NewExportConfig(opts...)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.InterfaceDeclaration(); got != tt.expected {
				t.Errorf("InterfaceDeclaration() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestWithConstants(t *testing.T) {
	cfg, err := solidity.NewExportConfig(
		solidity.WithConstants(strings.NewReader("  bytes32 private immutable CHAIN_CONFIG;")),
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Constants != "  bytes32 private immutable CHAIN_CONFIG;" {
		t.Errorf("unexpected constants: %s", cfg.Constants)
	}
}

func TestWithConstructor(t *testing.T) {
	constructor := `  constructor(bytes32 config) {
    CHAIN_CONFIG = config;
  }`
	cfg, err := solidity.NewExportConfig(
		solidity.WithConstructor(strings.NewReader(constructor)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Constructor != constructor {
		t.Errorf("unexpected constructor: %s", cfg.Constructor)
	}
}

func TestWithFunctions(t *testing.T) {
	functions := `  function getConfig() external view returns (bytes32) {
    return CHAIN_CONFIG;
  }`
	cfg, err := solidity.NewExportConfig(
		solidity.WithFunctions(strings.NewReader(functions)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Functions != functions {
		t.Errorf("unexpected functions: %s", cfg.Functions)
	}
}

func TestEmptyConfig(t *testing.T) {
	cfg, err := solidity.NewExportConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SortedImports()) != 0 {
		t.Error("expected no imports")
	}
	if cfg.InterfaceDeclaration() != "" {
		t.Error("expected empty interface declaration")
	}
	if cfg.Constants != "" {
		t.Error("expected empty constants")
	}
	if cfg.Constructor != "" {
		t.Error("expected empty constructor")
	}
	if cfg.Functions != "" {
		t.Error("expected empty functions")
	}
	if cfg.IncludeVerifierHash {
		t.Error("expected IncludeVerifierHash to be false by default")
	}
}

func newGroth16Options() []solidity.ExportOption {
	return []solidity.ExportOption{
		solidity.WithHashToFieldFunction(sha3.NewLegacyKeccak256()),
		solidity.WithVerifierHash(),
		solidity.WithImport(strings.NewReader(`import { B } from "b.sol";`)),
		solidity.WithImport(strings.NewReader(`import { A } from "a.sol";`)),
		solidity.WithInterface(strings.NewReader("IVerifier")),
		solidity.WithConstants(strings.NewReader("	bytes32 private immutable CHAIN_CONFIG;")),
		solidity.WithConstructor(strings.NewReader(`	constructor(bytes32 config) {
		CHAIN_CONFIG = config;
  }`)),
		solidity.WithFunctions(strings.NewReader(`	function getConfig() external view returns (bytes32) {
		return CHAIN_CONFIG;
  }`)),
	}
}

func newPlonkOptions() []solidity.ExportOption {
	return []solidity.ExportOption{
		solidity.WithVerifierHash(),
		solidity.WithImport(strings.NewReader(`import { B } from "b.sol";`)),
		solidity.WithImport(strings.NewReader(`import { A } from "a.sol";`)),
		solidity.WithInterface(strings.NewReader("IVerifier")),
		solidity.WithConstants(strings.NewReader("	bytes32 private immutable CHAIN_CONFIG;")),
		solidity.WithConstructor(strings.NewReader(`	constructor(bytes32 config) {
		CHAIN_CONFIG = config;
  }`)),
		solidity.WithFunctions(strings.NewReader(`	function getConfig() external view returns (bytes32) {
		return CHAIN_CONFIG;
  }`)),
	}
}

func TestWriteContractsGroth16Options(t *testing.T) {
	t.Skip("temporary test to write out existing contracts")
	assert := test.NewAssert(t)
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		cn := curveShortName(curve)
		// groth16 no commitment
		vk := groth16.NewVerifyingKey(curve)
		vkf, err := os.Open("testdata/blank_groth16_" + cn + "_nocommit.vk")
		assert.NoError(err)
		_, err = vk.ReadFrom(vkf)
		vkf.Close()
		assert.NoError(err)
		solf, err := os.Create("testdata/alloptions_groth16_" + cn + "_nocommit.sol")
		assert.NoError(err)
		err = vk.ExportSolidity(solf, newGroth16Options()...)
		solf.Close()
		assert.NoError(err)
		// groth16 single commitment
		vk = groth16.NewVerifyingKey(curve)
		vkf, err = os.Open("testdata/blank_groth16_" + cn + "_commit.vk")
		assert.NoError(err)
		_, err = vk.ReadFrom(vkf)
		vkf.Close()
		assert.NoError(err)
		solf, err = os.Create("testdata/alloptions_groth16_" + cn + "_commit.sol")
		assert.NoError(err)
		err = vk.ExportSolidity(solf, newGroth16Options()...)
		solf.Close()
		assert.NoError(err)
	}
}

func TestWriteContractsPlonkOptions(t *testing.T) {
	t.Skip("temporary test to write out existing contracts")
	assert := test.NewAssert(t)
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		cn := curveShortName(curve)
		// plonk no commitment
		vk := plonk.NewVerifyingKey(curve)
		vkf, err := os.Open("testdata/blank_plonk_" + cn + "_nocommit.vk")
		assert.NoError(err)
		_, err = vk.ReadFrom(vkf)
		vkf.Close()
		assert.NoError(err)
		solf, err := os.Create("testdata/alloptions_plonk_" + cn + "_nocommit.sol")
		assert.NoError(err)
		err = vk.ExportSolidity(solf, newPlonkOptions()...)
		solf.Close()
		assert.NoError(err)
		// plonk single commitment
		vk = plonk.NewVerifyingKey(curve)
		vkf, err = os.Open("testdata/blank_plonk_" + cn + "_commit.vk")
		assert.NoError(err)
		_, err = vk.ReadFrom(vkf)
		vkf.Close()
		assert.NoError(err)
		solf, err = os.Create("testdata/alloptions_plonk_" + cn + "_commit.sol")
		assert.NoError(err)
		err = vk.ExportSolidity(solf, newPlonkOptions()...)
		solf.Close()
		assert.NoError(err)
	}
}

func TestGroth16ConcurrentExport(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		t.Run(curve.String(), func(t *testing.T) {
			encoded, err := os.ReadFile("testdata/blank_groth16_" + curveShortName(curve) + "_commit.vk")
			require.NoError(t, err)
			vk := groth16.NewVerifyingKey(curve)
			_, err = vk.ReadFrom(bytes.NewReader(encoded))
			require.NoError(t, err)

			want := vk.Hash()
			// Hold the first export inside template execution while the second
			// reads the same key. A temporary sign change would invert its output.
			r, w := io.Pipe()
			defer r.Close()
			go func() { w.CloseWithError(vk.ExportSolidity(w, solidity.WithVerifierHash())) }()
			var first, second bytes.Buffer
			_, err = io.CopyN(&first, r, 1)
			require.NoError(t, err)
			require.Equal(t, want, vk.Hash())
			require.NoError(t, vk.ExportSolidity(&second, solidity.WithVerifierHash()))
			_, err = first.ReadFrom(r)
			require.NoError(t, err)
			require.Equal(t, first.Bytes(), second.Bytes())
			require.Equal(t, want, vk.Hash())
			require.Contains(t, first.String(), fmt.Sprintf("VERIFIER_HASH = 0x%x;", want))

			var after bytes.Buffer
			_, err = vk.WriteTo(&after)
			require.NoError(t, err)
			require.Equal(t, encoded, after.Bytes())
		})
	}
}

func TestGroth16ExportWithoutPrecompute(t *testing.T) {
	t.Run("bn254", func(t *testing.T) {
		encoded, err := os.ReadFile("testdata/blank_groth16_bn254_commit.vk")
		require.NoError(t, err)
		var loaded groth16_bn254.VerifyingKey
		_, err = loaded.ReadFrom(bytes.NewReader(encoded))
		require.NoError(t, err)

		// Copy only exported fields; unexported gammaNeg/deltaNeg stay zero.
		var raw groth16_bn254.VerifyingKey
		raw.G1 = loaded.G1
		raw.G2.Beta = loaded.G2.Beta
		raw.G2.Gamma = loaded.G2.Gamma
		raw.G2.Delta = loaded.G2.Delta
		raw.CommitmentKeys = loaded.CommitmentKeys
		raw.PublicAndCommitmentCommitted = loaded.PublicAndCommitmentCommitted

		var want, got bytes.Buffer
		require.NoError(t, loaded.ExportSolidity(&want, solidity.WithVerifierHash()))
		require.NoError(t, raw.ExportSolidity(&got, solidity.WithVerifierHash()))
		require.Equal(t, want.Bytes(), got.Bytes())
		require.Equal(t, loaded.Hash(), raw.Hash())
	})

	t.Run("bls12-381", func(t *testing.T) {
		encoded, err := os.ReadFile("testdata/blank_groth16_bls12381_commit.vk")
		require.NoError(t, err)
		var loaded groth16_bls12381.VerifyingKey
		_, err = loaded.ReadFrom(bytes.NewReader(encoded))
		require.NoError(t, err)

		// Copy only exported fields; unexported gammaNeg/deltaNeg stay zero.
		var raw groth16_bls12381.VerifyingKey
		raw.G1 = loaded.G1
		raw.G2.Beta = loaded.G2.Beta
		raw.G2.Gamma = loaded.G2.Gamma
		raw.G2.Delta = loaded.G2.Delta
		raw.CommitmentKeys = loaded.CommitmentKeys
		raw.PublicAndCommitmentCommitted = loaded.PublicAndCommitmentCommitted

		var want, got bytes.Buffer
		require.NoError(t, loaded.ExportSolidity(&want, solidity.WithVerifierHash()))
		require.NoError(t, raw.ExportSolidity(&got, solidity.WithVerifierHash()))
		require.Equal(t, want.Bytes(), got.Bytes())
		require.Equal(t, loaded.Hash(), raw.Hash())
	})
}

// The v1 fixture hashes are independent of the regenerable Solidity snapshots.
var fixtureHashes = map[string]string{
	"testdata/blank_groth16_bn254_nocommit.vk":    "92fd29be24d29f66fcd74b05008fffd34006e325ac3b4cbb9a8375b2ed55237d",
	"testdata/blank_groth16_bn254_commit.vk":      "c522491d3b8f0f65af346e5c062ad74d37eba1cd0bcc1447431f951234c06ad5",
	"testdata/blank_groth16_bls12381_nocommit.vk": "58cbc89c21f6a20110260d63128bd9788a2846463f2d0b9bd239e27c579378a0",
	"testdata/blank_groth16_bls12381_commit.vk":   "6c5e7b7b438d018b1caaf8d5f31469ed0d51f2cea99779dd28c204110d95ccc0",
	"testdata/blank_plonk_bn254_nocommit.vk":      "172a5693f6212e97e111031d1ee9b5f6ca65acd934a49e11f6a353bab9eb75e2",
	"testdata/blank_plonk_bn254_commit.vk":        "a768b67608f359eae100ac8ed5aa813b3f335d32c5814f8b8fdbcfe6a34ac269",
	"testdata/blank_plonk_bls12381_nocommit.vk":   "55c82689287380634c685619a7b46e89866576d55c2ff1e3d92aa2960d51f795",
	"testdata/blank_plonk_bls12381_commit.vk":     "4dd7c49460857ac7569e1d7fdcf0b94ac3cf72ef23f9633e09a1803732bb6cb3",
}

func TestOutput(t *testing.T) {
	assert := test.NewAssert(t)

	curves := []ecc.ID{ecc.BN254, ecc.BLS12_381}

	// helper to run snapshot comparison for a given VK file
	testSnapshot := func(assert *test.Assert, vk interface {
		io.ReaderFrom
		solidity.VerifyingKey
		Hash() [32]byte
	}, vkFile, blankFile, optionsFile string, optsFn func() []solidity.ExportOption) {
		vkf, err := os.Open(vkFile)
		assert.NoError(err)
		_, err = vk.ReadFrom(vkf)
		vkf.Close()
		assert.NoError(err)
		digest := fmt.Sprintf("%x", vk.Hash())
		assert.Equal(fixtureHashes[vkFile], digest)
		constant := "bytes32 public constant VERIFIER_HASH = 0x" + digest + ";"
		assert.Run(func(assert *test.Assert) {
			existing, err := os.ReadFile(blankFile)
			assert.NoError(err)
			var b bytes.Buffer
			err = vk.ExportSolidity(&b)
			assert.NoError(err)
			assert.Equal(existing, b.Bytes())
			assert.NotContains(b.String(), "VERIFIER_HASH")
		}, "blank")
		assert.Run(func(assert *test.Assert) {
			existing, err := os.ReadFile(optionsFile)
			assert.NoError(err)
			var b bytes.Buffer
			err = vk.ExportSolidity(&b, optsFn()...)
			assert.NoError(err)
			assert.Equal(existing, b.Bytes())
			assert.Contains(b.String(), constant)
		}, "options")
		assert.Run(func(assert *test.Assert) {
			var b strings.Builder
			assert.NoError(vk.ExportSolidity(&b, solidity.WithVerifierHash()))
			assert.Contains(b.String(), constant)
		}, "with-hash")
		if _, ok := vk.(groth16.VerifyingKey); ok {
			assert.Run(func(assert *test.Assert) {
				var b strings.Builder
				assert.NoError(vk.ExportSolidity(&b, solidity.WithHashToFieldFunction(sha256.New()), solidity.WithVerifierHash()))
				assert.Contains(b.String(), constant)
			}, "sha256")
		}
	}

	assert.Run(func(assert *test.Assert) {
		for _, curve := range curves {
			cn := curveShortName(curve)
			assert.Run(func(assert *test.Assert) {
				assert.Run(func(assert *test.Assert) {
					vk := groth16.NewVerifyingKey(curve)
					testSnapshot(assert, vk,
						fmt.Sprintf("testdata/blank_groth16_%s_nocommit.vk", cn),
						fmt.Sprintf("testdata/blank_groth16_%s_nocommit.sol", cn),
						fmt.Sprintf("testdata/alloptions_groth16_%s_nocommit.sol", cn),
						newGroth16Options,
					)
				}, "nocommit")
				assert.Run(func(assert *test.Assert) {
					vk := groth16.NewVerifyingKey(curve)
					testSnapshot(assert, vk,
						fmt.Sprintf("testdata/blank_groth16_%s_commit.vk", cn),
						fmt.Sprintf("testdata/blank_groth16_%s_commit.sol", cn),
						fmt.Sprintf("testdata/alloptions_groth16_%s_commit.sol", cn),
						newGroth16Options,
					)
				}, "commit")
			}, cn)
		}
	}, "groth16")
	assert.Run(func(assert *test.Assert) {
		for _, curve := range curves {
			cn := curveShortName(curve)
			assert.Run(func(assert *test.Assert) {
				assert.Run(func(assert *test.Assert) {
					vk := plonk.NewVerifyingKey(curve)
					testSnapshot(assert, vk,
						fmt.Sprintf("testdata/blank_plonk_%s_nocommit.vk", cn),
						fmt.Sprintf("testdata/blank_plonk_%s_nocommit.sol", cn),
						fmt.Sprintf("testdata/alloptions_plonk_%s_nocommit.sol", cn),
						newPlonkOptions,
					)
				}, "nocommit")
				assert.Run(func(assert *test.Assert) {
					vk := plonk.NewVerifyingKey(curve)
					testSnapshot(assert, vk,
						fmt.Sprintf("testdata/blank_plonk_%s_commit.vk", cn),
						fmt.Sprintf("testdata/blank_plonk_%s_commit.sol", cn),
						fmt.Sprintf("testdata/alloptions_plonk_%s_commit.sol", cn),
						newPlonkOptions,
					)
				}, "commit")
			}, cn)
		}
	}, "plonk")
}

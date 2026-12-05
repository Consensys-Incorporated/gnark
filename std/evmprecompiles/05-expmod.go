package evmprecompiles

import (
	"fmt"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
)

// Expmod implements [MODEXP] precompile contract at address 0x05.
//
// Internally, uses 4k elements for representing the base, exponent and modulus,
// upper bounding the sizes of the inputs. The runtime is constant regardless of
// the actual length of the inputs.
//
// The inputs are interpreted as integers. With a parameter type P whose
// modulus is 2^N-1 (e.g. emparams.Mod1e4096 with N = 4096), base, exp and
// modulus must be witness elements (or elements constructed with
// [emulated.ValueOf]) holding values in [0, 2^N), i.e. MODEXP inputs of at
// most N/8 bytes. The value 2^N-1 is supported for all three inputs. A
// constant modulus equal to 2^N-1 is rejected at compile time, see
// [emulated.Field.ModExp]. The result is the canonical residue, and 0 when the
// modulus is 0 or 1.
//
// [MODEXP]: https://github.com/ethereum/execution-specs/blob/master/src/ethereum/cancun/vm/precompiled_contracts/modexp.py
func Expmod[P emulated.FieldParams](api frontend.API, base, exp, modulus *emulated.Element[P]) *emulated.Element[P] {
	// x^0 = 1 (unless mod 0 or mod 1)
	// x mod 0 = 0
	// x mod 1 = 0
	// 0^0 = 1 (unless mod 0 or mod 1)

	f, err := emulated.NewField[P](api)
	if err != nil {
		panic(fmt.Sprintf("new field: %v", err))
	}
	// in case modulus is zero or one, then need to compute with dummy values and return zero as a result
	//
	// We test the integer value of the modulus for zero limb-wise. [Field.IsZero]
	// tests for zero modulo the emulation modulus, so it would also return 1
	// for a modulus equal to the emulation modulus (2^N-1), which is a valid
	// input. The limbs are range-checked by [Field.Select] below, and the
	// integer is zero if and only if all its limbs are zero.
	modulus.Initialize(api.Compiler().Field())
	var isZeroMod frontend.Variable = 1
	for i := range modulus.Limbs {
		isZeroMod = api.Mul(isZeroMod, api.IsZero(modulus.Limbs[i]))
	}
	isOneMod := f.IsZero(f.Sub(modulus, f.One()))
	isOneOrZeroMod := api.Or(isZeroMod, isOneMod)
	modulus = f.Select(isZeroMod, f.One(), modulus)
	res := f.ModExp(base, exp, modulus)
	res = f.Select(isOneOrZeroMod, f.Zero(), res)
	return res
}

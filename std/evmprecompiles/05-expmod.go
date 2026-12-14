package evmprecompiles

import (
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"
)

// Expmod implements [MODEXP] precompile contract at address 0x05.
//
// Parameter type P must have an emulation modulus of the form 2^N-1 (such as
// [emparams.Mod1e256], [emparams.Mod1e512] or [emparams.Mod1e4096]); calling
// Expmod with any other parameter type panics at compile time. The runtime is
// constant regardless of the actual length of the inputs.
//
// The inputs are interpreted as integers in [0, 2^N), i.e. MODEXP inputs of at
// most N/8 bytes, including 2^N-1 for all three inputs. base, exp and modulus
// must be witness elements or constants (e.g. [emulated.ValueOf] or
// [emulated.Field.NewElement]); an exponent computed in-circuit is reduced
// modulo 2^N-1. The result is the canonical residue, and 0 when the modulus is
// 0 or 1.
//
// [MODEXP]: https://github.com/ethereum/execution-specs/blob/master/src/ethereum/cancun/vm/precompiled_contracts/modexp.py
func Expmod[P emulated.FieldParams](api frontend.API, base, exp, modulus *emulated.Element[P]) *emulated.Element[P] {
	// x^0 = 1 (unless mod 0 or mod 1)
	// x mod 0 = 0
	// x mod 1 = 0
	// 0^0 = 1 (unless mod 0 or mod 1)

	var fp P
	p := fp.Modulus()
	if p.Sign() <= 0 || new(big.Int).Add(p, big.NewInt(1)).TrailingZeroBits() != uint(p.BitLen()) {
		panic(fmt.Sprintf("Expmod requires an all-ones emulation modulus 2^N-1 (e.g. emparams.Mod1e256, Mod1e512, Mod1e4096); got %s", p))
	}

	f, err := emulated.NewField[P](api)
	if err != nil {
		panic(fmt.Sprintf("new field: %v", err))
	}
	// in case modulus is zero or one, then need to compute with dummy values and return zero as a result
	//
	// We test the integer value of the modulus for zero from its limbs rather
	// than using [emulated.Field.IsZero], which also returns 1 for 2^N-1. The
	// limbs are range-checked to BitsPerLimb by [emulated.Field.Select] below
	// and zero-overflow is enforced by [emulated.Field.ModExp], so summing the
	// limbs cannot wrap the native field when BitsPerLimb + ceil(log2(len+1)) < FieldBitLen.
	if modulus.Limbs == nil {
		modulus.Initialize(api.Compiler().Field())
	}
	var isZeroMod frontend.Variable
	if len(modulus.Limbs) == 0 {
		isZeroMod = 1
	} else {
		_, bpl := emulated.GetEffectiveFieldParams[P](api.Compiler().Field())
		if int(bpl)+bits.Len(uint(len(modulus.Limbs))) < api.Compiler().FieldBitLen() {
			limbSum := modulus.Limbs[0]
			for i := 1; i < len(modulus.Limbs); i++ {
				limbSum = api.Add(limbSum, modulus.Limbs[i])
			}
			isZeroMod = api.IsZero(limbSum)
		} else {
			isZeroMod = api.IsZero(modulus.Limbs[0])
			for i := 1; i < len(modulus.Limbs); i++ {
				isZeroMod = api.Mul(isZeroMod, api.IsZero(modulus.Limbs[i]))
			}
		}
	}
	isOneMod := f.IsZero(f.Sub(modulus, f.One()))
	isOneOrZeroMod := api.Or(isZeroMod, isOneMod)
	modulus = f.Select(isZeroMod, f.One(), modulus)
	res := f.ModExp(base, exp, modulus)
	res = f.Select(isOneOrZeroMod, f.Zero(), res)
	return res
}

package maptocurve_increment

import (
	"math/big"
	"math/rand/v2"
	"testing"

	fp "github.com/consensys/gnark-crypto/ecc/grumpkin/fp"
)

// cbrtSearch is the search of the hint by cube roots alone, without the cubic
// residue symbol, as a reference.
func cbrtSearch(msg *big.Int) (uint64, fp.Element, bool) {
	var m, t, yBase, b fp.Element
	m.SetBigInt(msg)
	t.SetUint64(T)
	yBase.Mul(&m, &t)
	b.SetUint64(17)
	for k := uint64(0); k < T; k++ {
		var kk, y, rhs, x fp.Element
		kk.SetUint64(k)
		y.Add(&yBase, &kk)
		rhs.Square(&y)
		rhs.Add(&rhs, &b)
		if x.Cbrt(&rhs) != nil {
			return k, x, true
		}
	}
	var zero fp.Element
	return 0, zero, false
}

func randomMessages(n int) []*big.Int {
	r := rand.New(rand.NewPCG(1, 2)) //#nosec G404 -- Fixed seed for reproducible tests and benchmarks.
	q := fp.Modulus()
	msgs := make([]*big.Int, n)
	for i := range msgs {
		var e fp.Element
		e.SetUint64(r.Uint64())
		for j := 0; j < 4; j++ {
			var s fp.Element
			s.SetUint64(r.Uint64())
			e.Mul(&e, &s).Add(&e, &s)
		}
		msgs[i] = e.BigInt(new(big.Int))
		msgs[i].Mod(msgs[i], q)
	}
	return msgs
}

func TestYIncrementHintMatchesCbrtSearch(t *testing.T) {
	msgs := randomMessages(2000)
	msgs = append(msgs, big.NewInt(0), big.NewInt(1))
	for _, msg := range msgs {
		out := []*big.Int{new(big.Int), new(big.Int)}
		if err := yIncrementHint(nil, []*big.Int{msg}, out); err != nil {
			t.Fatal(err)
		}
		k, x, ok := cbrtSearch(msg)
		if !ok {
			t.Fatalf("msg %s: no k", msg)
		}
		if out[0].Uint64() != k || out[1].Cmp(x.BigInt(new(big.Int))) != 0 {
			t.Fatalf("msg %s: hint (%s, %s), reference (%d, %s)", msg, out[0], out[1], k, x.String())
		}
	}
}

func BenchmarkYIncrementHint(b *testing.B) {
	msgs := randomMessages(1024)
	out := []*big.Int{new(big.Int), new(big.Int)}
	in := []*big.Int{nil}
	b.ResetTimer()
	for i := range b.N {
		in[0] = msgs[i%len(msgs)]
		if err := yIncrementHint(nil, in, out); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCbrtSearch is the search without the cubic residue symbol.
func BenchmarkCbrtSearch(b *testing.B) {
	msgs := randomMessages(1024)
	b.ResetTimer()
	for i := range b.N {
		if _, _, ok := cbrtSearch(msgs[i%len(msgs)]); !ok {
			b.Fatal("no k")
		}
	}
}

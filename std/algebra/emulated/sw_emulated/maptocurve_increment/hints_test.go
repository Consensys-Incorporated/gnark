package maptocurve_increment

import (
	"math/big"
	"math/rand/v2"
	"testing"

	bn254fp "github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

// cbrtSearchBN254 is the search of yIncrementBN254 by cube roots alone,
// without the cubic residue symbol, as a reference.
func cbrtSearchBN254(msg *big.Int) (uint64, bn254fp.Element, bool) {
	var m, t, yBase, b bn254fp.Element
	m.SetBigInt(msg)
	t.SetUint64(T)
	yBase.Mul(&m, &t)
	b.SetUint64(3)
	for k := uint64(0); k < T; k++ {
		var kk, y, rhs, x bn254fp.Element
		kk.SetUint64(k)
		y.Add(&yBase, &kk)
		rhs.Square(&y)
		rhs.Sub(&rhs, &b)
		if x.Cbrt(&rhs) != nil {
			return k, x, true
		}
	}
	var zero bn254fp.Element
	return 0, zero, false
}

func randomMessagesBN254(n int) []*big.Int {
	r := rand.New(rand.NewPCG(1, 2))
	msgs := make([]*big.Int, n)
	for i := range msgs {
		var e bn254fp.Element
		e.SetUint64(r.Uint64())
		for j := 0; j < 4; j++ {
			var s bn254fp.Element
			s.SetUint64(r.Uint64())
			e.Mul(&e, &s).Add(&e, &s)
		}
		msgs[i] = e.BigInt(new(big.Int))
	}
	return msgs
}

func TestYIncrementBN254MatchesCbrtSearch(t *testing.T) {
	msgs := randomMessagesBN254(2000)
	msgs = append(msgs, big.NewInt(0), big.NewInt(1))
	for _, msg := range msgs {
		out := []*big.Int{new(big.Int), new(big.Int)}
		if err := yIncrementBN254(msg, out); err != nil {
			t.Fatal(err)
		}
		k, x, ok := cbrtSearchBN254(msg)
		if !ok {
			t.Fatalf("msg %s: no k", msg)
		}
		if out[0].Uint64() != k || out[1].Cmp(x.BigInt(new(big.Int))) != 0 {
			t.Fatalf("msg %s: hint (%s, %s), reference (%d, %s)", msg, out[0], out[1], k, x.String())
		}
	}
}

func BenchmarkYIncrementBN254(b *testing.B) {
	msgs := randomMessagesBN254(1024)
	out := []*big.Int{new(big.Int), new(big.Int)}
	b.ResetTimer()
	for i := range b.N {
		if err := yIncrementBN254(msgs[i%len(msgs)], out); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCbrtSearch is the search without the cubic residue symbol.
func BenchmarkCbrtSearch(b *testing.B) {
	msgs := randomMessagesBN254(1024)
	b.ResetTimer()
	for i := range b.N {
		if _, _, ok := cbrtSearchBN254(msgs[i%len(msgs)]); !ok {
			b.Fatal("no k")
		}
	}
}

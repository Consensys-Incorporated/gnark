// Copyright 2020-2025 Consensys Incorporated
// Licensed under the Apache License, Version 2.0. See the LICENSE file for details.

package utils

import (
	"math"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/stretchr/testify/require"
)

func TestFromInterfaceValidFormats(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("valid input should not panic")
		}
	}()

	var a fr.Element
	_, _ = a.SetRandom()

	_ = FromInterface(a)
	_ = FromInterface(&a)
	_ = FromInterface(12)
	_ = FromInterface(big.NewInt(-42))
	_ = FromInterface(*big.NewInt(42))
	_ = FromInterface("8000")

}

func TestUint64SliceSliceToIntSliceSlice(t *testing.T) {
	res, err := Uint64SliceSliceToIntSliceSlice([][]uint64{{0, math.MaxInt - 1}, {}})
	require.NoError(t, err)
	require.Equal(t, [][]int{{0, math.MaxInt - 1}, {}}, res)

	for _, v := range []uint64{math.MaxInt, math.MaxInt + 1, math.MaxUint64} {
		_, err := Uint64SliceSliceToIntSliceSlice([][]uint64{{1}, {2, v}})
		require.Error(t, err)
	}
}

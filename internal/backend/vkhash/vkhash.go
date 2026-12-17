// Package vkhash implements the common framing of gnark's v1 verifying-key hashes.
package vkhash

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// Digest streams a canonical key encoding into SHA-256.
type Digest struct {
	h    hash.Hash
	word [8]byte
}

// New starts a digest with a length-prefixed scheme and curve domain tag.
func New(domain string) *Digest {
	d := &Digest{h: sha256.New()}
	d.Uint64(uint64(len(domain)))
	d.Bytes([]byte(domain))
	return d
}

// Uint64 writes an integer or list length in big-endian order.
func (d *Digest) Uint64(v uint64) {
	binary.BigEndian.PutUint64(d.word[:], v)
	d.Bytes(d.word[:])
}

// Bytes writes an already encoded, fixed-width value without a length prefix.
func (d *Digest) Bytes(b []byte) {
	d.h.Write(b) // hash.Hash.Write never returns an error.
}

// Sum returns the verifying-key digest.
func (d *Digest) Sum() (sum [sha256.Size]byte) {
	d.h.Sum(sum[:0])
	return sum
}

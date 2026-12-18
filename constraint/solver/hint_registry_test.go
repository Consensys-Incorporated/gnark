package solver

import (
	"bytes"
	"encoding/json"
	"math/big"
	"reflect"
	"testing"

	"github.com/consensys/gnark/logger"
	"github.com/rs/zerolog"
)

func testIdempotentHint(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	results[0].Set(inputs[0])
	return nil
}

func testCollisionHintA(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	results[0].Add(inputs[0], big.NewInt(1))
	return nil
}

func testCollisionHintB(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	results[0].Add(inputs[0], big.NewInt(2))
	return nil
}

func TestRegisterHintIdempotent(t *testing.T) {
	id := GetHintID(testIdempotentHint)
	t.Cleanup(func() {
		registryM.Lock()
		delete(registry, id)
		registryM.Unlock()
	})

	origLogger := logger.Logger()
	var buf bytes.Buffer
	logger.Set(zerolog.New(&buf))
	t.Cleanup(func() {
		logger.Set(origLogger)
	})

	RegisterHint(testIdempotentHint)
	RegisterHint(testIdempotentHint)

	if buf.Len() != 0 {
		t.Fatalf("expected no log output on idempotent re-registration, got: %s", buf.String())
	}

	got := GetRegisteredHint(id)
	if got == nil {
		t.Fatalf("expected hint %d to remain registered", id)
	}
	if reflect.ValueOf(got).Pointer() != reflect.ValueOf(testIdempotentHint).Pointer() {
		t.Fatalf("registered hint pointer mismatch: got %s, want %s", GetHintName(got), GetHintName(testIdempotentHint))
	}
}

func TestRegisterHintCollision(t *testing.T) {
	collisionID := GetHintID(testCollisionHintB)
	t.Cleanup(func() {
		registryM.Lock()
		delete(registry, collisionID)
		registryM.Unlock()
	})

	RegisterNamedHint(testCollisionHintA, collisionID)

	origLogger := logger.Logger()
	var buf bytes.Buffer
	logger.Set(zerolog.New(&buf))
	t.Cleanup(func() {
		logger.Set(origLogger)
	})

	RegisterHint(testCollisionHintB)

	got := GetRegisteredHint(collisionID)
	if got == nil {
		t.Fatalf("expected hint %d to remain registered", collisionID)
	}
	if reflect.ValueOf(got).Pointer() != reflect.ValueOf(testCollisionHintA).Pointer() {
		t.Fatalf("existing hint was overwritten: got %s, want %s", GetHintName(got), GetHintName(testCollisionHintA))
	}

	var entry struct {
		Level    string `json:"level"`
		Existing string `json:"existing"`
		Name     string `json:"name"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("expected JSON warning log, got %q (err: %v)", buf.String(), err)
	}
	if entry.Level != zerolog.LevelWarnValue {
		t.Fatalf("expected log level %q, got %q (log: %s)", zerolog.LevelWarnValue, entry.Level, buf.String())
	}
	if want := GetHintName(testCollisionHintA); entry.Existing != want {
		t.Fatalf("expected existing=%q, got %q", want, entry.Existing)
	}
	if want := GetHintName(testCollisionHintB); entry.Name != want {
		t.Fatalf("expected name=%q, got %q", want, entry.Name)
	}
}

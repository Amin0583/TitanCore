package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func runStoreContractTests(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	if _, err := s.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	if err := s.Set(ctx, "k1", "v1", 2*time.Second); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	got, err := s.Get(ctx, "k1")
	if err != nil || got != "v1" {
		t.Fatalf("get mismatch: got=%q err=%v", got, err)
	}

	n1, err := s.Incr(ctx, "cnt", 10*time.Second)
	if err != nil || n1 != 1 {
		t.Fatalf("incr 1 failed: n=%d err=%v", n1, err)
	}
	n2, err := s.Incr(ctx, "cnt", 10*time.Second)
	if err != nil || n2 != 2 {
		t.Fatalf("incr 2 failed: n=%d err=%v", n2, err)
	}

	ttl, err := s.TTL(ctx, "cnt")
	if err != nil || ttl <= 0 {
		t.Fatalf("expected positive TTL, got %v err=%v", ttl, err)
	}

	if err := s.Del(ctx, "k1", "cnt"); err != nil {
		t.Fatalf("del failed: %v", err)
	}
	if _, err := s.Get(ctx, "k1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after del, got %v", err)
	}
}

func TestMemoryStoreContract(t *testing.T) {
	s := NewMemoryStore()
	defer s.Close()
	runStoreContractTests(t, s)
}

func TestRedisStoreWithMiniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	s, err := NewRedisStore(context.Background(), mr.Addr(), "")
	if err != nil {
		t.Fatalf("NewRedisStore failed: %v", err)
	}
	defer s.Close()
	runStoreContractTests(t, s)
}

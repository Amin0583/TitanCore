package cache

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrNotFound is returned when a cache key does not exist or has expired.
var ErrNotFound = errors.New("cache key not found")

// Store defines the cache and rate-limit primitive shared across Redis and in-memory modes.
type Store interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Incr(ctx context.Context, key string, ttlIfNew time.Duration) (int64, error)
	TTL(ctx context.Context, key string) (time.Duration, error)
	Del(ctx context.Context, keys ...string) error
	Mode() string
	Close() error
}

// RedisStore implements Store backed by Redis 7.
type RedisStore struct {
	client *redis.Client
}

// NewRedisStore connects to Redis and verifies connectivity with a short ping.
func NewRedisStore(ctx context.Context, addr, password string) (*RedisStore, error) {
	c := redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     password,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	if err := c.Ping(ctx).Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &RedisStore{client: c}, nil
}

// Get retrieves a string value from Redis.
func (r *RedisStore) Get(ctx context.Context, key string) (string, error) {
	val, err := r.client.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrNotFound
	}
	return val, err
}

// Set stores a string value with optional TTL.
func (r *RedisStore) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return r.client.Set(ctx, key, value, ttl).Err()
}

// Incr atomically increments an integer key and sets its TTL when newly created.
func (r *RedisStore) Incr(ctx context.Context, key string, ttlIfNew time.Duration) (int64, error) {
	n, err := r.client.Incr(ctx, key).Result()
	if err != nil {
		return 0, err
	}
	if n == 1 && ttlIfNew > 0 {
		_ = r.client.Expire(ctx, key, ttlIfNew).Err()
	}
	return n, nil
}

// TTL returns remaining key lifetime.
func (r *RedisStore) TTL(ctx context.Context, key string) (time.Duration, error) {
	d, err := r.client.TTL(ctx, key).Result()
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, nil
	}
	return d, nil
}

// Del deletes one or more keys from Redis.
func (r *RedisStore) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	return r.client.Del(ctx, keys...).Err()
}

// Mode identifies the backend storage mode.
func (r *RedisStore) Mode() string { return "redis" }

// Close closes the underlying Redis connection pool.
func (r *RedisStore) Close() error { return r.client.Close() }

type memEntry struct {
	val       string
	expiresAt time.Time
}

// MemoryStore is a thread-safe in-memory Store fallback for local dev/testing without Docker.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]memEntry
}

// NewMemoryStore creates an empty in-memory cache store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: make(map[string]memEntry)}
}

// Get returns a non-expired value from memory.
func (m *MemoryStore) Get(_ context.Context, key string) (string, error) {
	m.mu.RLock()
	item, ok := m.items[key]
	m.mu.RUnlock()
	if !ok {
		return "", ErrNotFound
	}
	if !item.expiresAt.IsZero() && time.Now().After(item.expiresAt) {
		m.mu.Lock()
		delete(m.items, key)
		m.mu.Unlock()
		return "", ErrNotFound
	}
	return item.val, nil
}

// Set saves a value in memory with optional expiration.
func (m *MemoryStore) Set(_ context.Context, key, value string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	m.items[key] = memEntry{val: value, expiresAt: exp}
	return nil
}

// Incr increments an integer counter and assigns ttlIfNew on first creation.
func (m *MemoryStore) Incr(_ context.Context, key string, ttlIfNew time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	item, ok := m.items[key]
	if ok && !item.expiresAt.IsZero() && now.After(item.expiresAt) {
		ok = false
	}
	if !ok {
		var exp time.Time
		if ttlIfNew > 0 {
			exp = now.Add(ttlIfNew)
		}
		m.items[key] = memEntry{val: "1", expiresAt: exp}
		return 1, nil
	}
	cur, err := strconv.ParseInt(item.val, 10, 64)
	if err != nil {
		cur = 0
	}
	cur++
	item.val = strconv.FormatInt(cur, 10)
	m.items[key] = item
	return cur, nil
}

// TTL returns remaining lifetime of key in memory.
func (m *MemoryStore) TTL(_ context.Context, key string) (time.Duration, error) {
	m.mu.RLock()
	item, ok := m.items[key]
	m.mu.RUnlock()
	if !ok || item.expiresAt.IsZero() {
		return 0, nil
	}
	rem := time.Until(item.expiresAt)
	if rem < 0 {
		return 0, nil
	}
	return rem, nil
}

// Del removes keys from memory.
func (m *MemoryStore) Del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.items, k)
	}
	return nil
}

// Mode identifies the backend storage mode.
func (m *MemoryStore) Mode() string { return "memory" }

// Close is a no-op for the in-memory store.
func (m *MemoryStore) Close() error { return nil }

package cache

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

// Distributed implements TokenCache using Valkey with server-assisted
// client-side caching.
// The generic type T represents the token type being cached.
type Distributed[T any] struct {
	client    *valkeyClient
	ttl       time.Duration
	strategy  EncryptionStrategy
	closeOnce sync.Once
}

// NewDistributed creates a new Valkey-backed cache with server-assisted client-side caching.
// The ttl parameter specifies how long tokens remain valid in the cache.
// The strategy parameter controls encryption of cached values; nil defaults to NoEncryptionStrategy.
func NewDistributed[T any](client valkey.Client, ttl time.Duration, strategy EncryptionStrategy) (*Distributed[T], error) {
	return newDistributed[T](&valkeyClient{client: client}, ttl, strategy), nil
}

func newDistributed[T any](client *valkeyClient, ttl time.Duration, strategy EncryptionStrategy) *Distributed[T] {
	if strategy == nil {
		strategy = &NoEncryptionStrategy{}
	}
	return &Distributed[T]{client: client, ttl: ttl, strategy: strategy}
}

// Get retrieves a token from the cache using server-assisted client-side caching.
// Returns the token, whether it was found, and any error.
// Decryption failures are returned as errors (the Instrumented wrapper records
// these as "error" status for observability). The corrupted entry is
// invalidated on a best-effort basis.
func (d *Distributed[T]) Get(ctx context.Context, key string) (T, bool, error) {
	var zero T

	storageKey := d.strategy.StorageKey(key)
	result, err := d.client.execute(ctx, func(op context.Context, client valkey.Client, probe bool) valkey.ValkeyResult {
		get := client.B().Get().Key(storageKey)
		if probe {
			return client.Do(op, get.Build())
		}
		return client.DoCache(op, get.Cache(), d.ttl)
	})
	if err != nil {
		// Key not found is not an error in our semantics
		if valkey.IsValkeyNil(err) {
			return zero, false, nil
		}
		return zero, false, fmt.Errorf("failed to get cached value: %w", err)
	}

	val, err := result.ToString()
	if err != nil {
		return zero, false, fmt.Errorf("failed to convert cached value to string: %w", err)
	}

	data, err := d.strategy.DecryptValue(ctx, val, key)
	if err != nil {
		// Best-effort invalidation of the corrupted entry.
		_ = d.Invalidate(ctx, key)

		return zero, false, fmt.Errorf("cache decryption failure for key %q: %w", key, err)
	}

	var token T
	if err := json.Unmarshal(data, &token); err != nil {
		return zero, false, fmt.Errorf("failed to unmarshal cached token: %w", err)
	}

	return token, true, nil
}

// Set stores a token in the cache with the configured TTL.
// The token is JSON-serialized before storage.
func (d *Distributed[T]) Set(ctx context.Context, key string, token T) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.client.breaker.blocked() {
		return errCircuitOpen
	}
	// Preserve nil collections across cache round trips, distinct from empty ones.
	data, err := json.Marshal(token, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true))
	if err != nil {
		return fmt.Errorf("failed to marshal token: %w", err)
	}

	value, err := d.strategy.EncryptValue(ctx, data, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt token: %w", err)
	}

	_, err = d.client.execute(ctx, func(op context.Context, client valkey.Client, _ bool) valkey.ValkeyResult {
		cmd := client.B().Set().Key(d.strategy.StorageKey(key)).Value(value).ExSeconds(int64(d.ttl.Seconds())).Build()
		return client.Do(op, cmd)
	})
	if err != nil {
		return fmt.Errorf("failed to set cached value: %w", err)
	}
	return nil
}

// Invalidate removes a token from the cache.
func (d *Distributed[T]) Invalidate(ctx context.Context, key string) error {
	_, err := d.client.execute(ctx, func(op context.Context, client valkey.Client, _ bool) valkey.ValkeyResult {
		return client.Do(op, client.B().Del().Key(d.strategy.StorageKey(key)).Build())
	})
	if err != nil {
		return fmt.Errorf("failed to invalidate cached value: %w", err)
	}
	return nil
}

// Close releases resources associated with the cache client and encryption strategy.
func (d *Distributed[T]) Close() error {
	d.closeOnce.Do(func() {
		d.client.close()
		if err := d.strategy.Close(); err != nil {
			slog.Warn("error closing encryption strategy", "error", err)
		}
	})
	return nil
}

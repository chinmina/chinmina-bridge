package cache

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valkey-io/valkey-go"
)

const valkeyTimeout = 200 * time.Millisecond

var errCircuitOpen = errors.New("valkey circuit open")

// Distributed implements TokenCache using Valkey with server-assisted
// client-side caching.
// The generic type T represents the token type being cached.
type Distributed[T any] struct {
	retryAt  atomic.Pointer[time.Time]
	mu       sync.Mutex
	options  valkey.ClientOption
	client   valkey.Client
	pending  *connectionAttempt
	closed   bool
	ttl      time.Duration
	strategy EncryptionStrategy
}

// NewDistributed creates a new Valkey-backed cache with server-assisted client-side caching.
// The ttl parameter specifies how long tokens remain valid in the cache.
// The strategy parameter controls encryption of cached values; nil defaults to NoEncryptionStrategy.
func NewDistributed[T any](valkeyClient valkey.Client, ttl time.Duration, strategy EncryptionStrategy) (*Distributed[T], error) {
	if strategy == nil {
		strategy = &NoEncryptionStrategy{}
	}
	return &Distributed[T]{
		client:   valkeyClient,
		ttl:      ttl,
		strategy: strategy,
	}, nil
}

type connectionAttempt struct {
	done   chan struct{}
	client valkey.Client
	err    error
}

func (d *Distributed[T]) connection(ctx context.Context) (valkey.Client, error) {
	attempt := d.connect()
	if attempt.done != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-attempt.done:
		}
	}
	return attempt.client, attempt.err
}

func (d *Distributed[T]) connect() *connectionAttempt {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return &connectionAttempt{err: valkey.ErrClosing}
	}
	if d.client != nil {
		return &connectionAttempt{client: d.client}
	}
	if d.pending == nil {
		d.pending = &connectionAttempt{done: make(chan struct{})}
		go d.dial(d.pending)
	}
	return d.pending
}

func (d *Distributed[T]) dial(attempt *connectionAttempt) {
	client, err := valkey.NewClient(d.options)
	if !d.publish(attempt, client, err) && client != nil {
		client.Close()
	}
}

func (d *Distributed[T]) publish(attempt *connectionAttempt, client valkey.Client, err error) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer close(attempt.done)
	d.pending = nil
	if d.closed {
		attempt.err = valkey.ErrClosing
		return false
	}
	if err != nil {
		attempt.err = fmt.Errorf("connecting to valkey: %w", err)
		return false
	}
	d.client = client
	attempt.client = client
	return true
}

func (d *Distributed[T]) execute(ctx context.Context, command func(context.Context, valkey.Client) valkey.ValkeyResult) (valkey.ValkeyResult, error) {
	if err := ctx.Err(); err != nil {
		return valkey.ValkeyResult{}, err
	}
	state := d.retryAt.Load()
	if state != nil {
		probe := new(time.Time)
		if state.IsZero() || time.Now().Before(*state) || !d.retryAt.CompareAndSwap(state, probe) {
			return valkey.ValkeyResult{}, errCircuitOpen
		}
		state = probe
		slog.Info("valkey circuit transition", "state", "half_open")
	}

	op, cancel := context.WithTimeout(ctx, valkeyTimeout)
	defer cancel()
	var result valkey.ValkeyResult
	client, err := d.connection(op)
	if err == nil {
		result = command(op, client)
		err = result.Error()
	}
	if err == nil || valkey.IsValkeyNil(err) {
		if state != nil && d.retryAt.CompareAndSwap(state, nil) {
			slog.Info("valkey circuit transition", "state", "closed")
		}
	} else if ctx.Err() == nil || state != nil {
		next := time.Now().Add(time.Second)
		if d.retryAt.CompareAndSwap(state, &next) {
			slog.Warn("valkey circuit transition", "state", "open")
		}
	}
	return result, err
}

// Get retrieves a token from the cache using server-assisted client-side caching.
// Returns the token, whether it was found, and any error.
// Decryption failures are returned as errors (the Instrumented wrapper records
// these as "error" status for observability). The corrupted entry is
// invalidated on a best-effort basis.
func (d *Distributed[T]) Get(ctx context.Context, key string) (T, bool, error) {
	var zero T

	storageKey := d.strategy.StorageKey(key)
	result, err := d.execute(ctx, func(op context.Context, client valkey.Client) valkey.ValkeyResult {
		return client.DoCache(op, client.B().Get().Key(storageKey).Cache(), d.ttl)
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
	// Preserve nil collections across cache round trips, distinct from empty ones.
	data, err := json.Marshal(token, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true))
	if err != nil {
		return fmt.Errorf("failed to marshal token: %w", err)
	}

	value, err := d.strategy.EncryptValue(ctx, data, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt token: %w", err)
	}

	_, err = d.execute(ctx, func(op context.Context, client valkey.Client) valkey.ValkeyResult {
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
	_, err := d.execute(ctx, func(op context.Context, client valkey.Client) valkey.ValkeyResult {
		return client.Do(op, client.B().Del().Key(d.strategy.StorageKey(key)).Build())
	})
	if err != nil {
		return fmt.Errorf("failed to invalidate cached value: %w", err)
	}
	return nil
}

// Close releases resources associated with the cache client and encryption strategy.
func (d *Distributed[T]) Close() error {
	if err := d.strategy.Close(); err != nil {
		slog.Warn("error closing encryption strategy", "error", err)
	}
	if client := d.detach(); client != nil {
		client.Close()
	}
	return nil
}

func (d *Distributed[T]) detach() valkey.Client {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return d.client
}

package cache

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

const valkeyTimeout = 200 * time.Millisecond

type valkeyClient struct {
	breaker circuitBreaker
	dial    func() (valkey.Client, error)
	mu      sync.Mutex
	client  valkey.Client
	pending *connectionAttempt
	closed  bool
}

type connectionAttempt struct {
	done   chan struct{}
	client valkey.Client
	err    error
}

func (cache *valkeyClient) connection(ctx context.Context) (valkey.Client, error) {
	client, pending := cache.connect()
	if pending == nil {
		if client == nil {
			return nil, valkey.ErrClosing
		}
		return client, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-pending.done:
		return pending.client, pending.err
	}
}

func (cache *valkeyClient) connect() (valkey.Client, *connectionAttempt) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.closed || cache.client != nil || cache.dial == nil {
		return cache.client, nil
	}
	if cache.pending == nil {
		cache.pending = &connectionAttempt{done: make(chan struct{})}
		go cache.initialize(cache.pending)
	}
	return nil, cache.pending
}

func (cache *valkeyClient) initialize(attempt *connectionAttempt) {
	client, err := cache.dial()
	if !cache.publish(attempt, client, err) && client != nil {
		client.Close()
	}
}

func (cache *valkeyClient) publish(attempt *connectionAttempt, client valkey.Client, err error) bool {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.closed {
		return false
	}
	defer close(attempt.done)
	cache.pending = nil
	if err != nil {
		attempt.err = fmt.Errorf("connecting to valkey: %w", err)
		return false
	}
	cache.client = client
	attempt.client = client
	return true
}

func (cache *valkeyClient) close() {
	if client := cache.detach(); client != nil {
		client.Close()
	}
}

func (cache *valkeyClient) detach() valkey.Client {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.closed = true
	if cache.pending != nil {
		cache.pending.err = valkey.ErrClosing
		close(cache.pending.done)
		cache.pending = nil
	}
	client := cache.client
	cache.client = nil
	return client
}

type valkeyCommand func(ctx context.Context, client valkey.Client, probe bool) valkey.ValkeyResult

func (cache *valkeyClient) execute(ctx context.Context, command valkeyCommand) (valkey.ValkeyResult, error) {
	if err := ctx.Err(); err != nil {
		return valkey.ValkeyResult{}, err
	}
	ticket, err := cache.breaker.admit()
	if err != nil {
		return valkey.ValkeyResult{}, err
	}
	op, cancel := context.WithTimeout(ctx, valkeyTimeout)
	defer cancel()
	var result valkey.ValkeyResult
	client, err := cache.connection(op)
	if err == nil {
		result = command(op, client, ticket.probe)
		err = result.Error()
	}
	cache.breaker.finish(ticket, err, ctx.Err())
	return result, err
}

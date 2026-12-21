package cache

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
)

func TestDistributedCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		unavailable := errors.New("offline")
		release := make(chan struct{})
		strategy := &mockStrategy{}
		store := newDistributed[any](&valkeyClient{dial: func() (valkey.Client, error) {
			<-release
			return nil, unavailable
		}}, time.Minute, strategy)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		assert.ErrorIs(t, store.Invalidate(ctx, "key"), context.Canceled)
		_, _, err := store.Get(t.Context(), "key")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorIs(t, store.Set(t.Context(), "key", make(chan int)), errCircuitOpen)
		assert.ErrorIs(t, store.Set(t.Context(), "key", testToken{}), errCircuitOpen)
		assert.Zero(t, strategy.encryptCalls)
		time.Sleep(time.Second)
		probe := make(chan error, 1)
		go func() { probe <- store.Invalidate(t.Context(), "key") }()
		synctest.Wait()
		_, _, err = store.Get(t.Context(), "other")
		assert.ErrorIs(t, err, errCircuitOpen)
		close(release)
		assert.ErrorIs(t, <-probe, unavailable)
		assert.ErrorIs(t, store.Invalidate(t.Context(), "key"), errCircuitOpen)
		require.NoError(t, store.Close())
		time.Sleep(time.Second)
		assert.ErrorIs(t, store.Invalidate(t.Context(), "key"), valkey.ErrClosing)
	})
}

func TestLocalWriteErrorsDoNotConsumeProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offline := errors.New("offline")
		strategy := &mockStrategy{encryptErr: errors.New("encryption failed")}
		store := newDistributed[any](&valkeyClient{dial: func() (valkey.Client, error) {
			return nil, offline
		}}, time.Minute, strategy)
		require.ErrorIs(t, store.Invalidate(t.Context(), "key"), offline)
		time.Sleep(time.Second)
		assert.ErrorContains(t, store.Set(t.Context(), "key", make(chan int)), "marshal")
		assert.ErrorIs(t, store.Set(t.Context(), "key", "value"), strategy.encryptErr)
		assert.ErrorIs(t, store.Invalidate(t.Context(), "key"), offline)
	})
}

type trackedClient struct {
	valkey.Client
	closes atomic.Int32
}

func (client *trackedClient) Close() { client.closes.Add(1) }

func TestSharedInitialConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		connected := &trackedClient{}
		release := make(chan struct{})
		client := &valkeyClient{dial: func() (valkey.Client, error) {
			attempts.Add(1)
			<-release
			return connected, nil
		}}
		const callers = 16
		for range callers {
			go func() {
				actual, err := client.connection(t.Context())
				assert.NoError(t, err)
				assert.Same(t, connected, actual)
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := client.connection(ctx)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, 20*time.Millisecond, time.Since(start))
		close(release)
		synctest.Wait()
		actual, err := client.connection(t.Context())
		require.NoError(t, err)
		assert.Same(t, connected, actual)
		assert.Equal(t, int32(1), attempts.Load())
		client.close()
		client.close()
		assert.Equal(t, int32(1), connected.closes.Load())
	})
}

func TestCloseDuringInitialConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		late := &trackedClient{}
		release := make(chan struct{})
		client := &valkeyClient{dial: func() (valkey.Client, error) {
			<-release
			return late, nil
		}}
		go func() {
			_, err := client.connection(t.Context())
			assert.ErrorIs(t, err, valkey.ErrClosing)
		}()
		synctest.Wait()
		client.close()
		close(release)
		synctest.Wait()
		assert.Equal(t, int32(1), late.closes.Load())
		_, err := client.connection(t.Context())
		assert.ErrorIs(t, err, valkey.ErrClosing)
	})
}

func TestNewDistributed_NilStrategy(t *testing.T) {
	cache, err := NewDistributed[CacheTestDummy](nil, 5*time.Minute, nil)
	require.NoError(t, err)
	assert.NotNil(t, cache)
	assert.IsType(t, &NoEncryptionStrategy{}, cache.strategy)
}

func TestNewDistributed_WithStrategy(t *testing.T) {
	strategy := &NoEncryptionStrategy{}

	cache, err := NewDistributed[CacheTestDummy](nil, 5*time.Minute, strategy)
	require.NoError(t, err)
	assert.NotNil(t, cache)
	assert.Same(t, strategy, cache.strategy)
}

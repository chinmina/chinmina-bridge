package cache

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
)

func TestDistributedCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, err := NewDistributed[testToken](nil, time.Minute, nil)
		require.NoError(t, err)
		unavailable := errors.New("offline")
		release := make(chan struct{})
		store.options.InitAddress = []string{"cache:6379"}
		store.options.DialCtxFn = func(context.Context, string, *net.Dialer, *tls.Config) (net.Conn, error) {
			<-release
			return nil, unavailable
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		assert.ErrorIs(t, store.Invalidate(ctx, "key"), context.Canceled)
		_, _, err = store.Get(t.Context(), "key")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorIs(t, store.Set(t.Context(), "key", testToken{}), errCircuitOpen)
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

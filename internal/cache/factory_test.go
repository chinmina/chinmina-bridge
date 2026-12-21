package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/chinmina/chinmina-bridge/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testToken struct {
	Value string
}

func TestNewFromConfig_InvalidValkeyAddress(t *testing.T) {
	for _, address := range []string{"valkey", "valkey:", ":6379", "valkey:0", "valkey:65536", "valkey:abc", "bad host:6379"} {
		t.Run(address, func(t *testing.T) {
			cfg := config.CacheConfig{Type: "valkey", Valkey: config.ValkeyConfig{Address: address}}
			store, err := NewFromConfig[testToken](t.Context(), cfg, time.Minute, 100)
			require.ErrorContains(t, err, "invalid valkey address")
			assert.Nil(t, store)
		})
	}
}

func TestNewFromConfig_ValkeyUnavailable(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	cfg := config.CacheConfig{Type: "valkey", Valkey: config.ValkeyConfig{Address: address}}
	store, err := NewFromConfig[testToken](t.Context(), cfg, time.Minute, 100)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, found, err := store.Get(ctx, "key")
	assert.Error(t, err)
	assert.False(t, found)
	assert.Error(t, store.Set(ctx, "key", testToken{}))
	assert.Error(t, store.Invalidate(ctx, "key"))
	assert.Less(t, time.Since(start), time.Second)
}

func TestNewFromConfig_Memory(t *testing.T) {
	ctx := context.Background()
	cacheConfig := config.CacheConfig{Type: "memory"}

	cache, err := NewFromConfig[testToken](
		ctx,
		cacheConfig,
		1*time.Minute,
		100,
	)

	require.NoError(t, err)
	assert.NotNil(t, cache)

	// Verify cleanup is a no-op
	err = cache.Close()
	assert.NoError(t, err)
}

func TestNewFromConfig_InvalidType(t *testing.T) {
	ctx := context.Background()
	cacheConfig := config.CacheConfig{Type: "redis"}

	cache, err := NewFromConfig[testToken](
		ctx,
		cacheConfig,
		1*time.Minute,
		100,
	)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid cache type")
	assert.Contains(t, err.Error(), "redis")
	assert.Nil(t, cache)
}

func TestNewFromConfig_ValkeyRequiresAddress(t *testing.T) {
	ctx := context.Background()
	cacheConfig := config.CacheConfig{
		Type: "valkey",
		Valkey: config.ValkeyConfig{
			Address: "", // Missing address
			TLS:     true,
		},
	}

	cache, err := NewFromConfig[testToken](
		ctx,
		cacheConfig,
		1*time.Minute,
		100,
	)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "valkey address is required")
	assert.Nil(t, cache)
}

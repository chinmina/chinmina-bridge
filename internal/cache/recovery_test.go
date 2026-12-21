//go:build integration

package cache

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/chinmina/chinmina-bridge/internal/testhelpers"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
)

func TestIntegrationRecoveryRequiresServerResponse(t *testing.T) {
	cfg := testhelpers.RunValkeyContainer(t).Valkey
	var connections atomic.Int32
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress:       []string{cfg.Address},
		Username:          cfg.Username,
		Password:          cfg.Password,
		DisableRetry:      true,
		PipelineMultiplex: -1,
		ConnWriteTimeout:  valkeyTimeout,
		Dialer:            net.Dialer{Timeout: valkeyTimeout},
		DialCtxFn: func(ctx context.Context, address string, dialer *net.Dialer, _ *tls.Config) (net.Conn, error) {
			connections.Add(1)
			return dialer.DialContext(ctx, "tcp", address)
		},
	})
	require.NoError(t, err)
	t.Cleanup(client.Close)
	store, err := NewDistributed[string](client, time.Minute, nil)
	require.NoError(t, err)
	ctx := t.Context()
	require.NoError(t, store.Set(ctx, "{probe}hot", "value"))
	_, found, err := store.Get(ctx, "{probe}hot")
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, client.DoCache(ctx, client.B().Get().Key("{probe}hot").Cache(), time.Minute).IsCacheHit())

	before := connections.Load()
	require.NoError(t, client.Do(ctx, client.B().ClientPause().Timeout(3000).All().Build()).Error())
	_, _, err = store.Get(ctx, "{probe}cold")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	time.Sleep(time.Second)
	_, found, err = store.Get(ctx, "{probe}hot")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, found)
	require.ErrorIs(t, store.Invalidate(ctx, "{probe}hot"), errCircuitOpen)
	require.Eventually(t, func() bool {
		value, found, err := store.Get(ctx, "{probe}hot")
		return err == nil && found && value == "value"
	}, 6*time.Second, 100*time.Millisecond)
	require.Greater(t, connections.Load(), before)
	value, found, err := store.Get(ctx, "{probe}hot")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "value", value)
	require.True(t, client.DoCache(ctx, client.B().Get().Key("{probe}hot").Cache(), time.Minute).IsCacheHit())
}

func TestIntegrationSlowIAMReconnect(t *testing.T) {
	cfg := testhelpers.RunValkeyContainer(t).Valkey
	cfg.IAMCacheName = "cache"
	awsCfg := testAWSConfig()
	var refreshes atomic.Int32
	awsCfg.Credentials = aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		refreshes.Add(1)
		select {
		case <-ctx.Done():
			return aws.Credentials{}, ctx.Err()
		case <-time.After(time.Second):
			return aws.Credentials{}, context.Canceled
		}
	})
	iam, err := IAMCredentialsFn(cfg, awsCfg)
	require.NoError(t, err)
	var reconnect atomic.Bool
	var socket net.Conn
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress:       []string{cfg.Address},
		PipelineMultiplex: -1,
		DisableRetry:      true,
		ConnWriteTimeout:  valkeyTimeout,
		Dialer:            net.Dialer{Timeout: valkeyTimeout},
		DialCtxFn: func(ctx context.Context, address string, dialer *net.Dialer, _ *tls.Config) (net.Conn, error) {
			if reconnect.Load() {
				time.Sleep(150 * time.Millisecond)
			}
			conn, err := dialer.DialContext(ctx, "tcp", address)
			if !reconnect.Load() {
				socket = conn
			}
			return conn, err
		},
		AuthCredentialsFn: func(auth valkey.AuthCredentialsContext) (valkey.AuthCredentials, error) {
			if reconnect.Load() {
				return iam(auth)
			}
			return valkey.AuthCredentials{Username: cfg.Username, Password: cfg.Password}, nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(client.Close)
	store, err := NewDistributed[string](client, time.Minute, nil)
	require.NoError(t, err)
	_, _, err = store.Get(t.Context(), "warm")
	require.NoError(t, err)
	reconnect.Store(true)
	require.NoError(t, socket.Close())
	var elapsed time.Duration
	require.Eventually(t, func() bool {
		start := time.Now()
		_, _, err = store.Get(t.Context(), "cold")
		elapsed = time.Since(start)
		return refreshes.Load() > 0
	}, 3*time.Second, 50*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	t.Logf("reconnect including delayed dial and IAM refresh: %s", elapsed)
	require.Less(t, elapsed, 600*time.Millisecond)
}

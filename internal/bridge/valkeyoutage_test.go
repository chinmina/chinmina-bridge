//go:build integration

package bridge

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chinmina/chinmina-bridge/internal/config"
	"github.com/chinmina/chinmina-bridge/internal/testhelpers"
	"github.com/stretchr/testify/require"
)

func TestIntegrationValkeyOutage(t *testing.T) {
	cfg := testhelpers.RunValkeyContainer(t)
	upstream := cfg.Valkey.Address
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	cfg.Valkey.Address = listener.Addr().String()

	type target struct {
		ctx     context.Context
		address string
	}
	var route atomic.Pointer[target]
	var attempts atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			attempts.Add(1)
			active := route.Load()
			if active == nil {
				_ = conn.Close()
				continue
			}
			go forwardValkey(active.ctx, conn, active.address)
		}
	}()

	harness := NewAPITestHarness(t, func(_ *APITestHarness, settings *config.Config) {
		settings.Cache = cfg
	})
	require.Zero(t, attempts.Load())
	harness.BuildkiteMock.RepositoryURL = "https://github.com/test-org/test-repo"
	harness.GitHubMock.Token = "ghs_outage"
	client := harness.Client()
	client.client = &http.Client{Timeout: 2 * time.Second}
	token := harness.PipelineToken()
	fallback := func() {
		t.Helper()
		before := harness.GitHubMock.RequestCount()
		start := time.Now()
		result, err := client.Token(token, "")
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Equal(t, "ghs_outage", result.Token)
		require.Greater(t, harness.GitHubMock.RequestCount(), before)
		t.Logf("fallback took %s", elapsed)
		require.Less(t, elapsed, 750*time.Millisecond)
	}
	recoverCache := func() context.CancelFunc {
		t.Helper()
		ctx, disconnect := context.WithCancel(t.Context())
		route.Store(&target{ctx: ctx, address: upstream})
		require.Eventually(t, func() bool {
			before := harness.GitHubMock.RequestCount()
			result, err := client.Token(token, "")
			return err == nil && result.Token == "ghs_outage" && before == harness.GitHubMock.RequestCount()
		}, 5*time.Second, 100*time.Millisecond)
		return disconnect
	}

	fallback()
	require.Positive(t, attempts.Load())
	before := attempts.Load()
	fallback()
	require.Equal(t, before, attempts.Load(), "skip dials during cooldown")
	disconnect := recoverCache()
	route.Store(nil)
	disconnect()
	token = harness.PipelineToken(WithPipeline("dropped", "pipeline-2"))
	fallback()
	disconnect = recoverCache()
	token = harness.PipelineToken(WithPipeline("silent", "pipeline-3"))
	silent, resume := context.WithCancel(t.Context())
	defer resume()
	route.Store(&target{ctx: silent})
	disconnect()
	fallback()
	time.Sleep(1100 * time.Millisecond)
	before = attempts.Load()
	fallback()
	require.Greater(t, attempts.Load(), before)
	resume()
	recoverCache()()
}

func forwardValkey(ctx context.Context, conn net.Conn, upstream string) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if upstream == "" {
		<-ctx.Done()
		return
	}
	backend, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
	if err != nil {
		return
	}
	defer backend.Close()
	go func() {
		_, _ = io.Copy(backend, conn)
		_ = backend.Close()
	}()
	_, _ = io.Copy(conn, backend)
}

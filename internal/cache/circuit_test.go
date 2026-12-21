package cache

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestCircuitBypassMetric(t *testing.T) {
	store := newDistributed[string](&valkeyClient{dial: func() (valkey.Client, error) {
		return nil, errors.New("offline")
	}}, time.Minute, nil)
	instrumented := NewInstrumented(store, "distributed")
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := cacheOperations
	defer func() { cacheOperations = previous }()
	counter, err := provider.Meter("test").Int64Counter("cache.operations")
	require.NoError(t, err)
	cacheOperations = counter
	require.Error(t, store.Invalidate(t.Context(), "key"))
	_, _, err = instrumented.Get(t.Context(), "key")
	require.ErrorIs(t, err, errCircuitOpen)
	var collected metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &collected))
	require.Len(t, collected.ScopeMetrics, 1)
	metrics := collected.ScopeMetrics[0].Metrics
	require.Len(t, metrics, 1)
	sum, ok := metrics[0].Data.(metricdata.Sum[int64])
	require.True(t, ok)
	require.Len(t, sum.DataPoints, 1)
	assert.Equal(t, int64(1), sum.DataPoints[0].Value)
	want := attribute.NewSet(
		attribute.String("cache.type", "distributed"),
		attribute.String("cache.operation", "get"),
		attribute.String("cache.status", "error"),
	)
	assert.Equal(t, want, sum.DataPoints[0].Attributes)
}

func TestCircuitRecovery(t *testing.T) {
	for _, test := range []struct {
		name   string
		result error
	}{{"hit", nil}, {"miss", valkey.Nil}} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				original := slog.Default()
				defer slog.SetDefault(original)
				slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
				var breaker circuitBreaker
				first, err := breaker.admit()
				require.NoError(t, err)
				late, err := breaker.admit()
				require.NoError(t, err)
				breaker.finish(first, context.DeadlineExceeded, nil)
				_, err = breaker.admit()
				require.ErrorIs(t, err, errCircuitOpen)
				time.Sleep(time.Second)
				probe, err := breaker.admit()
				require.NoError(t, err)
				require.True(t, probe.probe)
				_, err = breaker.admit()
				require.ErrorIs(t, err, errCircuitOpen)
				breaker.finish(probe, test.result, nil)
				breaker.finish(late, errors.New("stale failure"), nil)
				next, err := breaker.admit()
				require.NoError(t, err)
				assert.False(t, next.probe)
				assert.Contains(t, logs.String(), "state=open reason=timeout")
				assert.Contains(t, logs.String(), "state=half_open")
				assert.Contains(t, logs.String(), "state=closed")
				assert.NotContains(t, logs.String(), "stale failure")
			})
		})
	}
}

func TestCircuitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var breaker circuitBreaker
		first, err := breaker.admit()
		require.NoError(t, err)
		breaker.finish(first, context.Canceled, context.Canceled)
		next, err := breaker.admit()
		require.NoError(t, err)
		breaker.finish(next, errors.New("offline"), nil)
		time.Sleep(time.Second)
		probe, err := breaker.admit()
		require.NoError(t, err)
		breaker.finish(probe, context.DeadlineExceeded, context.DeadlineExceeded)
		retry, err := breaker.admit()
		require.NoError(t, err)
		assert.True(t, retry.probe)
	})
}

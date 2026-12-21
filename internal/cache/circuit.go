package cache

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

var errCircuitOpen = errors.New("valkey circuit open")

type circuitState uint8

const (
	closed circuitState = iota
	open
	halfOpen
)

type circuitBreaker struct {
	mu         sync.Mutex
	state      circuitState
	generation uint64
	retryAt    time.Time
}

type admission struct {
	generation uint64
	probe      bool
}

func (breaker *circuitBreaker) blocked() bool {
	breaker.mu.Lock()
	defer breaker.mu.Unlock()
	return breaker.blockedLocked()
}

func (breaker *circuitBreaker) blockedLocked() bool {
	return breaker.state == halfOpen || (breaker.state == open && time.Now().Before(breaker.retryAt))
}

func (breaker *circuitBreaker) admit() (admission, error) {
	ticket, err := breaker.reserve()
	if ticket.probe {
		slog.Info("valkey circuit transition", "state", "half_open")
	}
	return ticket, err
}

func (breaker *circuitBreaker) reserve() (admission, error) {
	breaker.mu.Lock()
	defer breaker.mu.Unlock()
	if breaker.blockedLocked() {
		return admission{}, errCircuitOpen
	}
	if breaker.state == open {
		breaker.state = halfOpen
	}
	return admission{generation: breaker.generation, probe: breaker.state == halfOpen}, nil
}

func (breaker *circuitBreaker) finish(ticket admission, err, callerErr error) {
	if err == nil || valkey.IsValkeyNil(err) {
		if ticket.probe && breaker.transition(ticket, closed, time.Time{}) {
			slog.Info("valkey circuit transition", "state", "closed")
		}
		return
	}
	if errors.Is(err, context.Canceled) || (callerErr != nil && errors.Is(err, callerErr)) {
		if ticket.probe && breaker.transition(ticket, open, time.Now()) {
			slog.Info("valkey circuit transition", "state", "open", "reason", "cancelled")
		}
		return
	}
	if breaker.transition(ticket, open, time.Now().Add(time.Second)) {
		slog.Warn("valkey circuit transition", "state", "open", "reason", failureReason(err))
	}
}

func (breaker *circuitBreaker) transition(ticket admission, state circuitState, retryAt time.Time) bool {
	breaker.mu.Lock()
	defer breaker.mu.Unlock()
	if ticket.generation != breaker.generation {
		return false
	}
	breaker.generation++
	breaker.state = state
	breaker.retryAt = retryAt
	return true
}

func failureReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if network, ok := errors.AsType[net.Error](err); ok {
		if network.Timeout() {
			return "timeout"
		}
		return "network"
	}
	return "valkey"
}

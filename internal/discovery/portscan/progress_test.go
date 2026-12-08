package portscan

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"dddd-next/internal/netguard"
)

func TestScanProgressSeparatesSweepAndRetry(t *testing.T) {
	var phase atomic.Bool
	var first, second, phases, completed atomic.Int32
	scanner := New(Options{
		Ports: []int{5055, 7680}, Threads: 2,
		OnAttempt: func(err error) {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("attempt error=%v, want timeout", err)
			}
			if phase.Load() {
				second.Add(1)
			} else {
				first.Add(1)
			}
		},
		OnRetry: func(n int) {
			phases.Add(1)
			if n != 2 || first.Load() != 2 || completed.Load() != 0 {
				t.Errorf("retry began before first sweep finished: n=%d first=%d completed=%d", n, first.Load(), completed.Load())
			}
			phase.Store(true)
		},
		OnComplete: func(err error) {
			completed.Add(1)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("final error=%v, want timeout", err)
			}
		},
	})
	scanner.dialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}
	for result := range scanner.Scan(context.Background(), []string{"127.0.0.1"}) {
		t.Errorf("timeout reported open: %v", result)
	}
	if first.Load() != 2 || second.Load() != 2 || phases.Load() != 1 || completed.Load() != 2 {
		t.Fatalf("first=%d retry=%d phases=%d completed=%d, want 2/2/1/2", first.Load(), second.Load(), phases.Load(), completed.Load())
	}
}

func TestScanDoesNotRetryNonTimeoutErrors(t *testing.T) {
	for _, failure := range []error{syscall.ECONNREFUSED, syscall.ENETUNREACH, syscall.ENOBUFS, netguard.ErrDenied} {
		t.Run(failure.Error(), func(t *testing.T) {
			var calls, completed, phases atomic.Int32
			scanner := New(Options{
				Ports: []int{5055}, Threads: 1,
				OnRetry: func(int) { phases.Add(1) },
				OnComplete: func(err error) {
					completed.Add(1)
					if !errors.Is(err, failure) {
						t.Errorf("final error=%v, want %v", err, failure)
					}
				},
			})
			scanner.dialContext = func(context.Context, string, string) (net.Conn, error) {
				calls.Add(1)
				return nil, failure
			}
			for result := range scanner.Scan(context.Background(), []string{"127.0.0.1"}) {
				t.Errorf("failed connection reported open: %v", result)
			}
			if calls.Load() != 1 || completed.Load() != 1 || phases.Load() != 0 {
				t.Fatalf("calls=%d completed=%d phases=%d, want 1/1/0", calls.Load(), completed.Load(), phases.Load())
			}
		})
	}
}

func TestScanCancellationSkipsQueuedRetries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var attempts, completed atomic.Int32
	scanner := New(Options{
		Ports: []int{5055, 7680}, Threads: 1,
		OnRetry: func(int) { cancel() },
		OnComplete: func(err error) {
			completed.Add(1)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled retry error=%v", err)
			}
		},
	})
	scanner.dialContext = func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		return nil, context.DeadlineExceeded
	}
	for result := range scanner.Scan(ctx, []string{"127.0.0.1"}) {
		t.Errorf("timeout reported open: %v", result)
	}
	if attempts.Load() != 2 || completed.Load() != 2 {
		t.Fatalf("attempts=%d completed=%d, want 2/2 with no retry after cancellation", attempts.Load(), completed.Load())
	}
}

func TestScanCancellationInterruptsDeferredRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var phase atomic.Bool
	var attempts, completed atomic.Int32
	started := make(chan struct{})
	scanner := New(Options{
		Ports: []int{5055, 7680}, Threads: 1,
		OnRetry: func(int) { phase.Store(true) },
		OnComplete: func(err error) {
			completed.Add(1)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled retry error=%v", err)
			}
		},
	})
	scanner.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		attempts.Add(1)
		if !phase.Load() {
			return nil, context.DeadlineExceeded
		}
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	out := scanner.Scan(ctx, []string{"127.0.0.1"})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("deferred retry did not start")
	}
	cancel()
	select {
	case result, ok := <-out:
		if ok {
			t.Errorf("cancelled scan reported open: %v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop deferred retry")
	}
	if attempts.Load() != 3 || completed.Load() != 2 {
		t.Fatalf("attempts=%d completed=%d, want 3/2", attempts.Load(), completed.Load())
	}
}

func TestScanCancellationDuringFirstPassFinalizesQueuedTimeouts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	var completed, phases atomic.Int32
	scanner := New(Options{
		Ports: []int{5055, 7680}, Threads: 1,
		OnRetry: func(int) { phases.Add(1) },
		OnComplete: func(err error) {
			completed.Add(1)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled first pass error=%v", err)
			}
		},
	})
	scanner.dialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		if strings.HasSuffix(address, ":5055") {
			return nil, context.DeadlineExceeded
		}
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	out := scanner.Scan(ctx, []string{"127.0.0.1"})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first sweep did not advance past queued timeout")
	}
	cancel()
	select {
	case _, ok := <-out:
		if ok {
			t.Error("cancelled scan reported an open port")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled first sweep did not close")
	}
	if completed.Load() != 2 || phases.Load() != 0 {
		t.Fatalf("completed=%d phases=%d, want 2/0", completed.Load(), phases.Load())
	}
}

func TestScanDeferredRetryRespectsConcurrencyLimit(t *testing.T) {
	var ports []int
	for p := 5000; p < 5016; p++ {
		ports = append(ports, p)
	}
	var active, maximum, attempts atomic.Int32
	scanner := New(Options{Ports: ports, Threads: 2})
	scanner.dialContext = func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); n > old; old = maximum.Load() {
			if maximum.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		return nil, context.DeadlineExceeded
	}
	for range scanner.Scan(context.Background(), []string{"127.0.0.1"}) {
		t.Error("timeout reported open")
	}
	if maximum.Load() > 2 || attempts.Load() != 32 || active.Load() != 0 {
		t.Fatalf("maximum=%d attempts=%d active=%d, want <=2/32/0", maximum.Load(), attempts.Load(), active.Load())
	}
}

func TestScanAlreadyCancelledDoesNotDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var attempts atomic.Int32
	scanner := New(Options{Ports: []int{5055}, Threads: 1})
	scanner.dialContext = func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		return nil, context.DeadlineExceeded
	}
	for range scanner.Scan(ctx, []string{"127.0.0.1"}) {
		t.Error("cancelled scan reported an open port")
	}
	if attempts.Load() != 0 {
		t.Fatalf("cancelled scan made %d dial(s)", attempts.Load())
	}
}

func TestCompletionIncludesClosedPorts(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	var completed, failed atomic.Int64
	opts := DefaultOptions()
	opts.Ports = []int{open.Addr().(*net.TCPAddr).Port, closedPort}
	opts.Threads = 1
	opts.OnComplete = func(err error) {
		completed.Add(1)
		if err != nil {
			failed.Add(1)
		}
	}
	n := 0
	for range New(opts).Scan(context.Background(), []string{"127.0.0.1"}) {
		n++
	}
	if n != 1 || completed.Load() != 2 || failed.Load() != 1 {
		t.Fatalf("open=%d completed=%d failed=%d", n, completed.Load(), failed.Load())
	}
}

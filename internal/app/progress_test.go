package app

import (
	"bytes"
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type progressTimeout struct{}

func (progressTimeout) Error() string   { return "fixture timeout" }
func (progressTimeout) Timeout() bool   { return true }
func (progressTimeout) Temporary() bool { return true }

func TestStageProgressCancellationDoesNotInventCompletedWork(t *testing.T) {
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	p := newStageProgress(ctx, &out, "TCP", "端点", 3)
	p.Advance(progressTimeout{})
	cancel()
	p.Close()
	p.Close()
	text := out.String()
	for _, part := range []string{"TCP", "1/3", "已取消", "超时 1"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %q in %s", part, text)
		}
	}
	if strings.Contains(text, "3/3") {
		t.Fatalf("invented completed work: %s", text)
	}
}

func TestStageProgressConcurrentUpdatesAndUnknownTotal(t *testing.T) {
	var out bytes.Buffer
	p := newStageProgress(context.Background(), &out, "HTTP", "结果事件", -1)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				p.Advance(nil)
			}
		}()
	}
	wg.Wait()
	p.Close()
	if text := out.String(); !strings.Contains(text, "200") || strings.Contains(text, "/-1") || strings.Contains(text, "NaN") {
		t.Fatalf("progress=%s", text)
	}
}

func TestProgressDisplayRefreshesOneLineAndPreservesResults(t *testing.T) {
	var out bytes.Buffer
	display := progressDisplay{out: &out, interactive: true, width: 80}
	display.Print("[进度] TCP 1/6", false)
	display.Print("[进度] TCP 2/6", false)
	if strings.Contains(out.String(), "\n") {
		t.Fatalf("intermediate progress appended lines: %q", out.String())
	}
	writeConsole(&out, "  [PortScan] 127.0.0.1:5055\n")
	display.Print("[进度] TCP 6/6", true)
	text := out.String()
	if !strings.Contains(text, "\r\x1b[2K  [PortScan] 127.0.0.1:5055\n") || !strings.HasSuffix(text, "[进度] TCP 6/6\n") {
		t.Fatalf("progress overwrote a result or omitted final newline: %q", text)
	}
}

func TestProgressDisplayRedirectedOutputAndNarrowTerminal(t *testing.T) {
	var log bytes.Buffer
	display := progressDisplay{out: &log}
	display.Print("[进度] TCP 1/6", false)
	display.Print("[进度] TCP 6/6", true)
	if text := log.String(); strings.ContainsAny(text, "\r\x1b") || strings.Count(text, "\n") != 2 {
		t.Fatalf("redirected output contains terminal controls: %q", text)
	}
	var terminal bytes.Buffer
	display = progressDisplay{out: &terminal, interactive: true, width: 20}
	display.Print(strings.Repeat("进度", 20), false)
	writeConsole(&terminal, "result\n")
	if strings.Contains(terminal.String(), strings.Repeat("进度", 5)) {
		t.Fatalf("progress wraps in narrow terminal: %q", terminal.String())
	}
	if progressInterval(false) != 30*time.Second || progressInterval(true) != 2*time.Second {
		t.Fatal("progress output frequency does not match terminal/log policy")
	}
}

func TestPortscanFailuresExcludeClosedTimeoutAndCancellation(t *testing.T) {
	t.Setenv("TANDEMSEC_SCAN_GATE", "")
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "")
	refused := error(syscall.ECONNREFUSED)
	if runtime.GOOS == "windows" {
		refused = syscall.Errno(10061)
	}
	var failures portscanFailures
	for _, err := range []error{nil, &net.OpError{Op: "dial", Net: "tcp", Err: refused}, context.DeadlineExceeded, context.Canceled} {
		failures.Observe(err)
	}
	if n, _ := failures.Snapshot(); n != 0 {
		t.Fatalf("normal closed, timeout or cancellation counted as network anomaly: %d", n)
	}
	unreachable := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
	failures.Observe(unreachable)
	failures.Observe(errors.New("relay connection failed"))
	if n, first := failures.Snapshot(); n != 2 || first != unreachable {
		t.Fatalf("connection errors were swallowed: %d, %v", n, first)
	}
	t.Setenv("TANDEMSEC_SCAN_GATE", "fixture-relay")
	failures.Observe(&net.OpError{Op: "dial", Net: "tcp", Err: refused})
	if n, _ := failures.Snapshot(); n != 3 {
		t.Fatalf("refused relay connection was mistaken for a closed target port: %d", n)
	}
}

func TestProgressRateHandlesZeroElapsed(t *testing.T) {
	text := progressLine("phase", "items", 0, 0, 0, 0, 0, false, true)
	if strings.Contains(text, "NaN") || strings.Contains(text, "Inf") || !strings.Contains(text, "0/0") {
		t.Fatalf("line=%s", text)
	}
}

type progressNotifyWriter struct {
	mu     sync.Mutex
	output bytes.Buffer
	notify chan struct{}
}

func (w *progressNotifyWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.output.Write(b)
	select {
	case w.notify <- struct{}{}:
	default:
	}
	return n, err
}
func TestStageProgressReportsWhileWaitingAndStops(t *testing.T) {
	out := &progressNotifyWriter{notify: make(chan struct{}, 4)}
	p := startStageProgress(context.Background(), out, "slow", "items", 10, 10*time.Millisecond)
	select {
	case <-out.notify:
	case <-time.After(4 * time.Second):
		p.Close()
		t.Fatal("no progress update while waiting")
	}
	p.Close()
	// Close waits for the ticker goroutine; no concurrent writer remains.
	out.mu.Lock()
	text := out.output.String()
	out.mu.Unlock()
	if !strings.Contains(text, "0/10") {
		t.Fatalf("progress=%s", text)
	}
}

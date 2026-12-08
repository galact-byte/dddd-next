package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"

	"dddd-next/internal/netguard"
)

type stageProgress struct {
	completed atomic.Int64
	failed    atomic.Int64
	timeouts  atomic.Int64
	stop      chan struct{}
	stopped   chan struct{}
	once      sync.Once
}

func newStageProgress(ctx context.Context, out io.Writer, stage, unit string, total int64) *stageProgress {
	return startStageProgress(ctx, out, stage, unit, total, progressInterval(isProgressTerminal(out)))
}

func progressInterval(interactive bool) time.Duration {
	if interactive {
		return 2 * time.Second
	}
	return 30 * time.Second
}

func isProgressTerminal(out io.Writer) bool {
	file, ok := out.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func startStageProgress(ctx context.Context, out io.Writer, stage, unit string, total int64, interval time.Duration) *stageProgress {
	p := &stageProgress{stop: make(chan struct{}), stopped: make(chan struct{})}
	display := progressDisplay{out: out, interactive: isProgressTerminal(out)}
	start := time.Now()
	go func() {
		defer close(p.stopped)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		print := func(final bool) {
			line := progressLine(stage, unit, p.completed.Load(), total, p.failed.Load(), p.timeouts.Load(), time.Since(start), ctx.Err() != nil, final)
			if display.interactive && !final {
				state := ""
				if ctx.Err() != nil {
					state = "取消中 "
				}
				line = fmt.Sprintf("[进度] %s %s%s | %s | 超时 %d", stage, state, progressCount(p.completed.Load(), total), time.Since(start).Round(time.Second), p.timeouts.Load())
			}
			display.Print(line, final)
		}
		for {
			select {
			case <-ticker.C:
				print(false)
			case <-p.stop:
				print(true)
				return
			}
		}
	}()
	return p
}

func (p *stageProgress) Advance(err error) {
	p.completed.Add(1)
	if err != nil && !errors.Is(err, context.Canceled) {
		p.failed.Add(1)
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			p.timeouts.Add(1)
		}
	}
}

func (p *stageProgress) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() { close(p.stop) })
	<-p.stopped
}

func progressLine(stage, unit string, completed, total, failed, timeouts int64, elapsed time.Duration, canceled, final bool) string {
	state := "进行中"
	if final {
		state = "已结束"
	}
	if canceled {
		if final {
			state = "已取消"
		} else {
			state = "取消中，等待在途操作"
		}
	}
	count := progressCount(completed, total)
	rate := 0.0
	if elapsed > 0 {
		rate = float64(completed) / elapsed.Seconds()
	}
	return fmt.Sprintf("[进度] %s | %s | %s %s | 耗时 %s | %.1f/s | 未成功 %d | 已识别超时 %d", stage, state, unit, count, elapsed.Round(100*time.Millisecond), rate, failed, timeouts)
}

func progressCount(completed, total int64) string {
	if total < 0 {
		return fmt.Sprintf("%d", completed)
	}
	percent := 0.0
	if total > 0 {
		percent = 100 * float64(completed) / float64(total)
	}
	return fmt.Sprintf("%d/%d %.1f%%", completed, total, percent)
}

// Console messages clear a live progress line before writing a complete record.
// The same lock serializes stdout results and stderr progress in a terminal.
var console = struct {
	sync.Mutex
	line io.Writer
}{}

type progressDisplay struct {
	out         io.Writer
	interactive bool
	width       int
}

func (d progressDisplay) Print(line string, final bool) {
	console.Lock()
	defer console.Unlock()
	clearProgressLine()
	if d.interactive && !final {
		width := d.width
		if file, ok := d.out.(*os.File); ok {
			width, _, _ = term.GetSize(int(file.Fd()))
		}
		if width <= 1 {
			width = 80
		}
		// Leave the last column unused to prevent terminal autowrap.
		line = ansi.Truncate(line, width-1, "…")
		fmt.Fprint(d.out, "\r\x1b[2K", line)
		console.line = d.out
		return
	}
	fmt.Fprintln(d.out, line)
}

func clearProgressLine() {
	if console.line != nil {
		fmt.Fprint(console.line, "\r\x1b[2K")
		console.line = nil
	}
}

func writeConsole(out io.Writer, text string) {
	console.Lock()
	defer console.Unlock()
	clearProgressLine()
	fmt.Fprint(out, text)
}

func consolePrintf(format string, args ...any) {
	writeConsole(os.Stdout, fmt.Sprintf(format, args...))
}

func consolePrintln(args ...any) {
	writeConsole(os.Stdout, fmt.Sprintln(args...))
}

// Track refusal and timeout separately from other connection failures.
// Keep unexpected errors visible without printing one line per failed endpoint.
type portscanFailures struct {
	sync.Mutex
	count int64
	first error
}

func (f *portscanFailures) Observe(err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return
	}
	// A refused relay connection says nothing about the target port.
	if !netguard.Enabled() && (errors.Is(err, syscall.ECONNREFUSED) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061)))) {
		return
	}
	f.Lock()
	defer f.Unlock()
	f.count++
	if f.first == nil {
		f.first = err
	}
}

func (f *portscanFailures) Snapshot() (int64, error) {
	f.Lock()
	defer f.Unlock()
	return f.count, f.first
}

func (p *Pipeline) progress(ctx context.Context, stage, unit string, total int64) *stageProgress {
	return newStageProgress(ctx, os.Stderr, stage, unit, total)
}

package engine

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/cdp"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"golang.org/x/sys/windows"
)

func launchPipeBrowser(ctx context.Context, launch *launcher.Launcher) (*rod.Browser, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	binary := launch.Get(flags.Bin)
	if binary == "" {
		return nil, nil, fmt.Errorf("controlled headless requires an installed browser")
	}
	input, writer, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	reader, output, err := os.Pipe()
	if err != nil {
		input.Close()
		writer.Close()
		return nil, nil, err
	}
	closePipes := func() { input.Close(); writer.Close(); reader.Close(); output.Close() }
	for _, file := range []*os.File{input, output} {
		if err := windows.SetHandleInformation(windows.Handle(file.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			closePipes()
			return nil, nil, err
		}
	}
	launch.Delete(flags.RemoteDebuggingPort).
		Set("remote-debugging-pipe").
		Set("remote-debugging-io-pipes", fmt.Sprintf("%d,%d", input.Fd(), output.Fd()))
	cmd := exec.CommandContext(ctx, binary, launch.FormatArgs()...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(input.Fd()), syscall.Handle(output.Fd())}}
	if err := cmd.Start(); err != nil {
		closePipes()
		return nil, nil, err
	}
	input.Close()
	output.Close()
	browserContext, cancel := context.WithCancel(ctx)
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			writer.Close()
			reader.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
	}
	// Rod's event pump retains the context used by Connect. Keep it alive for
	// the browser lifetime; cancelling a temporary connection context drops
	// Fetch events and leaves intercepted navigations permanently paused.
	connectTimer := time.AfterFunc(30*time.Second, cancel)
	browser := rod.New().Context(browserContext).Client(cdp.New().Start(&pipeCDP{reader: bufio.NewReader(reader), writer: writer}))
	err = browser.Connect()
	timerStopped := connectTimer.Stop()
	if err == nil && !timerStopped {
		err = context.DeadlineExceeded
	}
	if err != nil {
		stop()
		return nil, nil, fmt.Errorf("connect browser over inherited CDP pipes: %w", err)
	}
	return browser, stop, nil
}

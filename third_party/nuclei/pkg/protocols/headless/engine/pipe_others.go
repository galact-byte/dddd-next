//go:build !windows

package engine

import (
	"context"
	"fmt"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
)

func launchPipeBrowser(context.Context, *launcher.Launcher) (*rod.Browser, func(), error) {
	return nil, nil, fmt.Errorf("controlled browser isolation is currently supported only on Windows")
}

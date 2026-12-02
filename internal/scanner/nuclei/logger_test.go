package nuclei

import (
	"context"
	"errors"
	"testing"

	"github.com/projectdiscovery/gologger/levels"
	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
)

func TestSDKLoggerCanReportProtocolFailures(t *testing.T) {
	stop := errors.New("stop before engine initialization")
	options := buildSDKOptions(DefaultOptions())
	options = append(options, func(e *nucleilib.NucleiEngine) error {
		e.Logger.SetMaxLevel(levels.LevelVerbose)
		e.Logger.Warning().Msg("protocol failure regression")
		return stop
	})
	_, err := nucleilib.NewNucleiEngineCtx(context.Background(), options...)
	if !errors.Is(err, stop) {
		t.Fatalf("initialization error = %v", err)
	}
}

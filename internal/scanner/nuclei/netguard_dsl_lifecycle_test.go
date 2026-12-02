package nuclei

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	sdkdsl "github.com/projectdiscovery/nuclei/v3/pkg/operators/common/dsl"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns/dnsclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

func newSDKDSLTestEngine(t *testing.T, ctx context.Context, resolver string, dial func(context.Context, string, string) (net.Conn, error)) *nucleilib.NucleiEngine {
	t.Helper()
	opts := DefaultOptions()
	opts.TemplatesDir = t.TempDir()
	opts.NoInteractsh = true
	options := buildSDKOptions(opts)
	options = append(options, nucleilib.WithControlledDialer(dial), func(engine *nucleilib.NucleiEngine) error {
		engine.Options().InternalResolversList = []string{resolver}
		engine.Options().ControlledContext = ctx
		return nil
	})
	engine, err := nucleilib.NewNucleiEngineCtx(ctx, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	return engine
}

func TestSDKDSLResolveCancellationAndClose(t *testing.T) {
	for _, action := range []string{"cancel", "close"} {
		t.Run(action, func(t *testing.T) {
			socket, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			received, readerDone := make(chan struct{}, 1), make(chan struct{})
			var hits atomic.Int32
			go func() {
				defer close(readerDone)
				buffer := make([]byte, 4096)
				for {
					if _, _, err := socket.ReadFrom(buffer); err != nil {
						return
					}
					hits.Add(1)
					select {
					case received <- struct{}{}:
					default:
					}
				}
			}()
			defer func() { _ = socket.Close(); <-readerDone }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			engine := newSDKDSLTestEngine(t, ctx, socket.LocalAddr().String(), (&net.Dialer{}).DialContext)
			resolve := sdkdsl.ForOptions(engine.Options())["resolve"]
			done := make(chan error, 1)
			go func() { _, err := resolve("probe.invalid"); done <- err }()
			select {
			case <-received:
			case <-time.After(2 * time.Second):
				t.Fatal("DSL query did not reach local DNS target")
			}
			if action == "cancel" {
				cancel()
			} else {
				engine.Close()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("interrupted DSL resolution returned success")
				}
			case <-time.After(500 * time.Millisecond):
				t.Error("DSL query survived engine cancellation/close")
				cancel()
				<-done
			}
			before := hits.Load()
			if _, err := resolve("after-stop.invalid"); err == nil {
				t.Error("DSL resolution after stop returned success")
			}
			if got := hits.Load(); got != before {
				t.Errorf("stopped DSL execution sent %d new DNS requests", got-before)
			}
		})
	}
}

func TestSDKDSLExecutionsDoNotShareResolversOrCachedMatchers(t *testing.T) {
	resolverA, hitsA := startSDKDNSTarget(t, "udp")
	resolverB, hitsB := startSDKDNSTarget(t, "udp")
	addressA := strings.TrimPrefix(resolverA, "udp:")
	addressB := strings.TrimPrefix(resolverB, "udp:")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	engineA := newSDKDSLTestEngine(t, ctx, addressA, (&net.Dialer{}).DialContext)
	var deniedB atomic.Int32
	engineB := newSDKDSLTestEngine(t, ctx, addressB, func(context.Context, string, string) (net.Conn, error) {
		deniedB.Add(1)
		return nil, fmt.Errorf("second execution denies DNS")
	})
	newMatcher := func(options *types.Options) *matchers.Matcher {
		matcher := &matchers.Matcher{
			Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
			DSL:  []string{"resolve('probe.invalid') == '203.0.113.7'"},
		}
		if err := matcher.CompileMatchers(options); err != nil {
			t.Fatal(err)
		}
		return matcher
	}
	matcherA, matcherB := newMatcher(engineA.Options()), newMatcher(engineB.Options())
	if !matcherA.MatchDSL(nil) || matcherB.MatchDSL(nil) {
		t.Fatal("DSL expression cache reused another execution's resolver or authorization")
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 || deniedB.Load() == 0 {
		t.Fatalf("resolver counts A=%d B=%d, B denied dials=%d", hitsA.Load(), hitsB.Load(), deniedB.Load())
	}
	engineA.Close()
	if _, err := sdkdsl.HelperFunctions["resolve"]("unbound.invalid"); err == nil {
		t.Fatal("closing one execution unlocked the global resolver while another remained active")
	}
	if matcherB.MatchDSL(nil) || hitsB.Load() != 0 {
		t.Fatal("closing another execution changed the remaining execution's refusal")
	}
	if matcherA.MatchDSL(nil) || hitsA.Load() != 1 {
		t.Fatal("closed execution's compiled helper sent another DNS query")
	}
	engineB.Close()
	if _, err := dnsclientpool.Get(&types.Options{}, &dnsclientpool.Configuration{}); err != nil {
		t.Fatalf("closed execution leaked its global DNS binding: %v", err)
	}
}

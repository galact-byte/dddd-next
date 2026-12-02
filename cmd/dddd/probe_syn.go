package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"time"

	"dddd-next/internal/discovery/portscan"
	"dddd-next/internal/discovery/synscan"
	"dddd-next/internal/netguard"
)

// runSYNProbe is a private executor protocol, not the normal scan pipeline.
// It takes exactly one already-authorized literal address and no expansions.
func runSYNProbe(args []string) int {
	flags := flag.NewFlagSet("probe-syn", flag.ContinueOnError)
	host := flags.String("host", "", "literal authorized IP")
	ports := flags.String("ports", "", "authorized port specification")
	rate := flags.Int("rate", 0, "packets per second")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	parsed, err := portscan.ParsePortSpec(*ports)
	if flags.NArg() != 0 || net.ParseIP(*host) == nil || *ports == "" || len(*ports) > 3000 || err != nil || len(parsed) == 0 || *rate < 1 || netguard.Enabled() {
		fmt.Fprintln(os.Stderr, "invalid isolated SYN probe request")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	results, err := synscan.ScanRaw(ctx, *host, *ports, synscan.Options{Rate: *rate})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	open := make([]int, 0, len(results))
	allowed := make(map[int]bool, len(parsed))
	for _, port := range parsed {
		allowed[port] = true
	}
	for _, result := range results {
		if result.Host != *host || !allowed[result.Port] {
			fmt.Fprintln(os.Stderr, "SYN probe returned an unexpected endpoint")
			return 1
		}
		open = append(open, result.Port)
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Ports []int `json:"ports"`
	}{open}); err != nil {
		return 1
	}
	return 0
}

package app

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"dddd-next/internal/config"
)

func TestControlledSYNFailurePropagatesFromPipeline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.SetDeadline(time.Now().Add(time.Second))
			var request map[string]any
			_ = json.NewDecoder(connection).Decode(&request)
			_, _ = connection.Write([]byte("{\"ok\":false,\"error\":\"raw SYN unavailable\"}\n"))
			_ = connection.Close()
		}
	}()
	defer func() { listener.Close(); <-done }()
	pipeline := &Pipeline{cfg: config.Config{
		Targets: []string{"127.0.0.1"}, ScanType: "syn", Ports: "18080",
		SYNScanRate: 10000, SkipHostDiscovery: true,
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := pipeline.Run(ctx); err == nil || !strings.Contains(strings.ToLower(err.Error()), "syn") {
		t.Fatalf("controlled SYN failure was reported as success or without a useful error: %v", err)
	}
}

func TestControlledSYNRefusalDoesNotDowngradeToTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("TANDEMSEC_SCAN_GATE", listener.Addr().String())
	t.Setenv("TANDEMSEC_SCAN_TOKEN", "0123456789abcdef0123456789abcdef")
	var mutex sync.Mutex
	var networks []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			_ = connection.SetDeadline(time.Now().Add(time.Second))
			var request struct {
				Network string `json:"network"`
			}
			_ = json.NewDecoder(connection).Decode(&request)
			mutex.Lock()
			networks = append(networks, request.Network)
			mutex.Unlock()
			_, _ = connection.Write([]byte("{\"ok\":false}\n"))
			_ = connection.Close()
		}
	}()
	defer func() { listener.Close(); <-done }()
	pipeline := &Pipeline{cfg: config.Config{ScanType: "syn", Ports: "18080", SYNScanRate: 10000, SkipHostDiscovery: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if result, err := pipeline.scanPorts(ctx, []string{"127.0.0.1"}); err == nil || len(result) != 0 {
		t.Fatalf("refused SYN scan must fail without ports: result=%v err=%v", result, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(networks) != 1 || networks[0] != "syn" {
		t.Fatalf("SYN refusal changed scan mode: %v", networks)
	}
}

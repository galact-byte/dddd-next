package app

import (
	"dddd-next/internal/config"
	"testing"
)

func TestIsolatedTemplateOptionsReachNuclei(t *testing.T) {
	for _, flag := range []string{"-headless", "-code"} {
		cfg, err := config.ParseArgs([]string{"dddd", "-t", "127.0.0.1", flag})
		if err != nil {
			t.Fatal(err)
		}
		options := buildNucleiOptions(cfg)
		if options.Headless != (flag == "-headless") || options.Code != (flag == "-code") {
			t.Fatalf("isolated template switch lost: %+v", options)
		}
	}
}

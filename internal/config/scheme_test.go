package config

import "testing"

func TestNoFallbackSchemeFlagIsOptIn(t *testing.T) {
	defaults, err := ParseArgs([]string{"dddd", "-t", "http://127.0.0.1/"})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.NoFallbackScheme {
		t.Fatal("scheme preservation must not change the existing default")
	}
	cfg, err := ParseArgs([]string{"dddd", "-t", "http://127.0.0.1/", "-no-fallback-scheme"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NoFallbackScheme {
		t.Fatal("explicit input scheme was not preserved")
	}
}

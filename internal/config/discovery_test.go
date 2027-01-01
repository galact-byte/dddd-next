package config

import "testing"

func TestPathDiscoveryConfiguration(t *testing.T) {
	cfg, err := ParseArgs([]string{"dddd", "-t", "http://example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DiscoverPaths || cfg.DiscoverPathsLimit != 12 {
		t.Fatalf("discovery defaults = enabled:%v limit:%d", cfg.DiscoverPaths, cfg.DiscoverPathsLimit)
	}
	cfg, err = ParseArgs([]string{"dddd", "-t", "http://example.invalid", "-discover-paths", "-discover-paths-limit", "3", "-no-dir"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DiscoverPaths || cfg.DiscoverPathsLimit != 3 || !cfg.SkipDir {
		t.Fatalf("path discovery must be independently configurable: %+v", cfg)
	}
	for _, value := range []string{"0", "-1", "101"} {
		cfg, err := ParseArgs([]string{"dddd", "-t", "http://example.invalid", "-discover-paths", "-discover-paths-limit", value})
		if err == nil {
			err = cfg.Validate()
		}
		if err == nil {
			t.Fatalf("invalid discovery limit %s accepted", value)
		}
	}
}

package config

import "testing"

func TestIsolatedTemplateSwitches(t *testing.T) {
	for _, flag := range []string{"-headless", "-code"} {
		cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", flag})
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, deny := range []string{"-no-poc", "-no-web-poc"} {
			cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", flag, deny})
			if err == nil {
				err = cfg.Validate()
			}
			if err == nil {
				t.Fatalf("%s must reject %s", flag, deny)
			}
		}
	}
}

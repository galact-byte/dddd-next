package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseArgsPortFile(t *testing.T) {
	for _, flag := range []string{"-pf", "-portf"} {
		t.Run(flag, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "端口 列表.txt")
			if err := os.WriteFile(path, []byte("\ufeff# ports\r\n\r\n443,80\r\n8080-8082\r\n80\r\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", flag, path, "-np", "443"})
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Ports != "80,443,8080,8081,8082" || cfg.ExcludePorts != "443" {
				t.Fatalf("ports=%q excluded=%q", cfg.Ports, cfg.ExcludePorts)
			}
		})
	}
}

func TestParseArgsPortFileInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, content, want string
	}{
		{"empty", "", "empty"},
		{"comments", "\ufeff# comment\r\n  \r\n", "empty"},
		{"zero", "80\n0\n", "line 2"},
		{"too high", "80\n65536\n", "line 2"},
		{"reversed range", "# ports\n443-80", "line 2"},
		{"text", "80\nhttp\n", "line 2"},
		{"separators", ",,,\n", "line 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ports.txt")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", "-pf", path})
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", path)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%v; want file path and %q", err, tc.want)
			}
		})
	}
}

func TestParseArgsPortFilePathErrors(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "missing.txt"), t.TempDir()} {
		_, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", "-pf", path})
		if err == nil || strings.Contains(err.Error(), "flag provided but not defined") {
			t.Fatalf("path=%q error=%v; want port file validation error", path, err)
		}
	}
}

func TestParseArgsPortFileConflicts(t *testing.T) {
	for _, portFlag := range []string{"-p", "-port"} {
		for _, fileFlag := range []string{"-pf", "-portf"} {
			for _, flags := range [][]string{{portFlag, "", fileFlag, "missing.txt"}, {fileFlag, "missing.txt", portFlag, "80"}} {
				_, err := ParseArgs(append([]string{"dddd", "-t", "127.0.0.1"}, flags...))
				if err == nil || !strings.Contains(err.Error(), "cannot combine") {
					t.Fatalf("flags=%v error=%v; want explicit conflict before opening file", flags, err)
				}
			}
		}
	}
}

func TestParseArgsPortFileLongLine(t *testing.T) {
	// The complete valid port set is larger than bufio.Scanner's default token.
	parts := make([]string, 65535)
	for i := range parts {
		parts[i] = strconv.Itoa(i + 1)
	}
	content := strings.Join(parts, ",")
	path := filepath.Join(t.TempDir(), "all.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", "-pf", path})
	if err != nil || cfg.Ports != content {
		t.Fatalf("full port file: error=%v, count=%d", err, strings.Count(cfg.Ports, ",")+1)
	}
}

func TestParseArgsPortFileAllAliases(t *testing.T) {
	for _, spec := range []string{"all", "full"} {
		t.Run(spec, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ports.txt")
			if err := os.WriteFile(path, []byte(spec+"\n80,443\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", "-pf", path})
			if err != nil {
				t.Fatal(err)
			}
			ports := strings.Split(cfg.Ports, ",")
			if len(ports) != 65535 || ports[0] != "1" || ports[len(ports)-1] != "65535" {
				t.Fatalf("%s: count=%d first=%q last=%q", spec, len(ports), ports[0], ports[len(ports)-1])
			}
		})
	}
}

func TestParseArgsPortFileTop2000(t *testing.T) {
	path := filepath.Join(t.TempDir(), "top2000.txt")
	var file strings.Builder
	for port := 2000; port > 0; port-- {
		fmt.Fprintf(&file, "%d\n", port)
	}
	if err := os.WriteFile(path, []byte(file.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseArgs([]string{"dddd", "-t", "127.0.0.1", "-pf", path})
	if err != nil {
		t.Fatal(err)
	}
	ports := strings.Split(cfg.Ports, ",")
	if len(ports) != 2000 || ports[0] != "1" || ports[1999] != "2000" {
		t.Fatalf("top2000: count=%d first=%q last=%q", len(ports), ports[0], ports[len(ports)-1])
	}
}

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dddd-next/internal/config"
)

func TestGeneralPOCsWithoutFingerprint(t *testing.T) {
	if root := os.Getenv("DDDD_GENERAL_FIXTURE"); root != "" {
		runGeneralPOCFixture(t, root)
		return
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/general-fixture" {
			fmt.Fprint(w, "general-positive-marker")
			return
		}
		fmt.Fprint(w, "<html><title>Unidentified fixture</title></html>")
	}))
	defer server.Close()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"enabled", "no-general", "no-poc", "no-web-poc", "filtered"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"dict/shirokeys.txt":  "kPH+bIxk5D2deZiIxcaaaA==\n",
				"fingers/finger.yaml": "Unrelated-Product:\n  - 'body=\"unmatched-93715\"'\n",
				"pocs/mapping.yaml":   "General-Poc-Leak:\n  type: [root]\n  pocs: [general-fixture]\nUnrelated-Product:\n  type: [root]\n  pocs: [product-fixture]\n",
			}
			for _, id := range []string{"general-fixture", "product-fixture"} {
				files["nuclei-templates/"+id+".yaml"] = fmt.Sprintf(`id: %s
info:
  name: Local general target fixture
  author: dddd-next
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/general-fixture"]
    matchers:
      - type: word
        words: ["general-positive-marker"]
`, id)
			}
			for relative, content := range files {
				path := filepath.Join(root, filepath.FromSlash(relative))
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestGeneralPOCsWithoutFingerprint$", "-test.count=1")
			cmd.Env = append(os.Environ(), "DDDD_GENERAL_FIXTURE="+root, "DDDD_GENERAL_MODE="+mode, "DDDD_GENERAL_TARGET="+server.URL)
			for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
				cmd.Env = append(cmd.Env, key+"="+filepath.Join(root, "user"))
			}
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fixture process: %v\n%s", err, output)
			}
		})
	}
}

func runGeneralPOCFixture(t *testing.T, root string) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Targets = []string{os.Getenv("DDDD_GENERAL_TARGET")}
	cfg.SkipDir, cfg.NoHostBind, cfg.NoBrute, cfg.NoGoPoc, cfg.NoInteractsh = true, true, true, true, true
	cfg.OutputType, cfg.Output = "json", filepath.Join(root, "result.json")
	cfg.HTMLOutput = ""
	mode := os.Getenv("DDDD_GENERAL_MODE")
	cfg.DisableGeneralPoc = mode == "no-general"
	cfg.NoPoc, cfg.NoWebPoc = mode == "no-poc", mode == "no-web-poc"
	if mode == "filtered" {
		cfg.Severity = []string{"critical"}
	}
	p, err := New(cfg, root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	runErr, closeErr := p.Run(ctx), p.Close()
	if runErr != nil || closeErr != nil {
		t.Fatalf("run: %v; close: %v", runErr, closeErr)
	}
	data, err := os.ReadFile(cfg.Output)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var record struct {
			Kind    string              `json:"kind"`
			Finding struct{ ID string } `json:"finding"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.Kind == "finding" {
			ids = append(ids, record.Finding.ID)
		}
	}
	if mode == "enabled" {
		if len(ids) != 1 || ids[0] != "general-fixture" {
			t.Fatalf("unidentified live target findings = %v, want only general-fixture", ids)
		}
	} else if len(ids) != 0 {
		t.Fatalf("%s must produce no findings, got %v", mode, ids)
	}
}

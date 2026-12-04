package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIndexTemplatesPreservesOrderExtensionsAndErrorPolicy(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a/Demo.yaml", "b/demo.yaml", "b/ignored.YAML", "b/other.yml", "b/extra.yaml"} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("not parsed by index"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"demo": filepath.Join(dir, "a", "Demo.yaml"), "extra": filepath.Join(dir, "b", "extra.yaml")}
	for _, strict := range []bool{false, true} {
		got, err := indexTemplates(context.Background(), dir, strict)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("strict=%v: index=%v, error=%v", strict, got, err)
		}
		missing, err := indexTemplates(context.Background(), filepath.Join(dir, "absent"), strict)
		if len(missing) != 0 || (strict && !os.IsNotExist(err)) || (!strict && err != nil) {
			t.Fatalf("strict=%v missing dir: index=%v, error=%v", strict, missing, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := indexTemplates(ctx, dir, strict); !errors.Is(err, context.Canceled) {
			t.Fatalf("strict=%v cancellation: %v", strict, err)
		}
	}
}

func TestFreshTemplateIndexRemainsCachedWithinPipeline(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "nuclei-templates")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{configDir: dir}
	if got := p.freshTemplateIndex(); len(got) != 0 {
		t.Fatalf("initial index = %v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "later.yaml"), []byte("id: later\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := p.freshTemplateIndex(); len(got) != 0 {
		t.Fatalf("cached pipeline unexpectedly reindexed: %v", got)
	}
	fresh := &Pipeline{configDir: dir}
	if got := fresh.freshTemplateIndex()["later"]; got != filepath.Join(root, "later.yaml") {
		t.Fatalf("new pipeline index = %q", got)
	}
}

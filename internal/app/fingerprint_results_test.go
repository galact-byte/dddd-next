package app

import (
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"dddd-next/internal/discovery/httpprobe"
	"dddd-next/internal/fingerprint"
	"dddd-next/internal/reporter"
	"dddd-next/internal/types"
)

func TestRecordHTTPFingerprintsPreservesHitsReportsAndAssets(t *testing.T) {
	for _, failReport := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "report-failure"}[failReport], func(t *testing.T) {
			dir := t.TempDir()
			rules := filepath.Join(dir, "finger.yaml")
			if err := os.WriteFile(rules, []byte("Product:\n  - 'body=\"fixture\"'\n"), 0600); err != nil {
				t.Fatal(err)
			}
			engine, stats, err := fingerprint.LoadYAML(rules)
			if err != nil || stats.Compiled != 1 {
				t.Fatalf("load rules: %+v, %v", stats, err)
			}
			csvPath := filepath.Join(dir, "assets.csv")
			assets, err := reporter.NewAssetCSVFile(csvPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = assets.Close() })
			sink := &httpFingerprintRecorder{fail: failReport}
			p := &Pipeline{finger: engine, reporter: sink, assets: assets}
			resp := httpprobe.Response{
				URL: "http://fixture.local:8080/login", Body: "fixture", Title: "Demo",
				StatusCode: 200, A: []string{"127.0.0.1"}, Technologies: []string{"Tech", "", "Tech"},
			}
			hits := map[string][]string{resp.URL: {"previous"}}
			active, passive := p.recordHTTPFingerprints(resp, hits)
			if active != 1 || passive != 2 {
				t.Fatalf("counts = %d/%d, want 1/2", active, passive)
			}
			if want := []string{"previous", "Product", "Tech", "Tech"}; !reflect.DeepEqual(hits[resp.URL], want) {
				t.Fatalf("hits = %v, want %v", hits, want)
			}
			wantFP := []types.Fingerprint{
				{Name: "Product", Target: resp.URL, Source: "rule", Confidence: 90, Evidence: `body="fixture"`},
				{Name: "Tech", Target: resp.URL, Source: "wappalyzer", Confidence: 75},
				{Name: "Tech", Target: resp.URL, Source: "wappalyzer", Confidence: 75},
			}
			if !reflect.DeepEqual(sink.fingerprints, wantFP) {
				t.Fatalf("reported fingerprints = %+v, want %+v", sink.fingerprints, wantFP)
			}
			if err := assets.Close(); err != nil || p.assetErr != nil {
				t.Fatalf("asset write/close: %v / %v", p.assetErr, err)
			}
			file, err := os.Open(csvPath)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			rows, err := csv.NewReader(file).ReadAll()
			if err != nil || len(rows) != 2 {
				t.Fatalf("CSV rows = %v, err = %v", rows, err)
			}
			fields := make(map[string]string)
			for i, key := range rows[0] {
				fields[key] = rows[1][i]
			}
			if fields["url"] != resp.URL || fields["fingerprints"] != "Product;Tech;previous" {
				t.Fatalf("asset fields = %v", fields)
			}
		})
	}
}

type httpFingerprintRecorder struct {
	fingerprints []types.Fingerprint
	fail         bool
}

func (r *httpFingerprintRecorder) WriteFingerprint(target string, fp types.Fingerprint) error {
	if target != fp.Target {
		return errors.New("fingerprint target mismatch")
	}
	r.fingerprints = append(r.fingerprints, fp)
	if r.fail && len(r.fingerprints) == 1 {
		return errors.New("fixture report failure")
	}
	return nil
}
func (*httpFingerprintRecorder) WriteFinding(types.Finding) error { return nil }
func (*httpFingerprintRecorder) Close() error                     { return nil }

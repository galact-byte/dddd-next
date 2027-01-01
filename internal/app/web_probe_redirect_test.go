package app

import (
	"testing"

	"dddd-next/internal/discovery/httpprobe"
)

func TestSameOriginRedirectTargetWithFollowedResponse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		final string
		want  string
	}{
		{"same origin", "http://example.test/login.php", "http://example.test/login.php"},
		{"different host", "http://other.test/login.php", ""},
		{"different scheme", "https://example.test/login.php", ""},
		{"same URL", "http://example.test/", ""},
		{"invalid URL", "://invalid", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := httpprobe.Response{URL: "http://example.test/", FinalURL: tc.final, StatusCode: 200}
			if got := sameOriginRedirectTarget(resp); got != tc.want {
				t.Fatalf("redirect target = %q, want %q", got, tc.want)
			}
		})
	}
}

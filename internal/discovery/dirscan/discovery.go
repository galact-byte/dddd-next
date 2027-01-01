package dirscan

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"dddd-next/internal/discovery/httpprobe"
	"golang.org/x/net/html"
)

// DiscoveryPaths is a bounded, non-recursive list, independent of dir.yaml's
// product fingerprint paths. Return a copy so callers cannot change defaults.
func DiscoveryPaths(limit int) []string {
	paths := []string{"/admin/", "/login", "/login.php", "/user/login", "/manager/html", "/swagger-ui.html", "/swagger/index.html", "/api-docs", "/robots.txt", "/sitemap.xml", "/actuator/health", "/console/"}
	if limit <= 0 {
		return nil
	}
	if limit < len(paths) {
		paths = paths[:limit]
	}
	return paths
}

// IsPathDiscovery requires a successful, nonempty response unlike two missing
// paths. This confirms a distinct page, never a data leak or authentication gap.
func IsPathDiscovery(candidate httpprobe.Response, baselines []httpprobe.Response) bool {
	if candidate.Failed || candidate.StatusCode < 200 || candidate.StatusCode >= 300 || strings.TrimSpace(candidate.Body) == "" || len(baselines) < 2 {
		return false
	}
	contentType := strings.ToLower(candidate.ContentType)
	if contentType == "" {
		contentType = http.DetectContentType([]byte(candidate.Body))
	}
	if !strings.HasPrefix(contentType, "text/") && !strings.Contains(contentType, "json") && !strings.Contains(contentType, "xml") {
		return false
	}
	signature := pageSignature(candidate)
	first := pageSignature(baselines[0])
	for _, baseline := range baselines {
		if baseline.Failed || baseline.StatusCode < 200 || baseline.StatusCode >= 600 {
			return false
		}
		sig := pageSignature(baseline)
		if sig == signature {
			return false
		}
		// If successful missing-page responses do not agree even after
		// normalization, do not guess whether another response is genuine.
		if (baseline.StatusCode < 300 || baselines[0].StatusCode < 300) && sig != first {
			return false
		}
	}
	return true
}

var dynamicPageToken = regexp.MustCompile(`(?i)\b[0-9a-f]{12,}\b|\b\d+\b`)

func pageSignature(resp httpprobe.Response) string {
	body := resp.Body
	if u, err := url.Parse(resp.URL); err == nil && len(u.Path) > 1 {
		for _, path := range []string{resp.URL, u.EscapedPath(), u.Path, url.QueryEscape(u.Path)} {
			if path != "" {
				body = strings.ReplaceAll(body, path, "REQUEST_PATH")
			}
		}
	}
	body = dynamicPageToken.ReplaceAllString(body, "DYNAMIC_TOKEN")
	tokens := html.NewTokenizer(strings.NewReader(body))
	var signature strings.Builder
	ignored := false
	for {
		kind := tokens.Next()
		if kind == html.ErrorToken {
			if tokens.Err() != io.EOF {
				return strings.Join(strings.Fields(body), " ")
			}
			return signature.String()
		}
		token := tokens.Token()
		if token.Data == "script" || token.Data == "style" {
			ignored = kind != html.EndTagToken
			continue
		}
		if ignored {
			continue
		}
		switch kind {
		case html.StartTagToken, html.SelfClosingTagToken:
			signature.WriteString("<" + token.Data + ">")
		case html.EndTagToken:
			signature.WriteString("</" + token.Data + ">")
		case html.TextToken:
			signature.WriteString(strings.Join(strings.Fields(token.Data), " "))
		}
	}
}

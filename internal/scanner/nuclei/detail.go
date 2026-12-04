package nuclei

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

func findingDetail(ev *output.ResultEvent) string {
	parts := []string{}
	if isLoginFinding(ev) {
		user, pass, hasUser, hasPass := loginValues(ev.Metadata)
		// Some templates use literal credentials rather than payloads. Read only
		// the matched request, never infer a password from a template description.
		if !hasUser || !hasPass {
			u, p, foundUser, foundPass := requestLogin(ev.Request)
			if !hasUser {
				user, hasUser = u, foundUser
			}
			if !hasPass {
				pass, hasPass = p, foundPass
			}
		}
		if hasUser {
			parts = append(parts, fmt.Sprintf("username=%q", user))
		}
		if hasPass {
			parts = append(parts, fmt.Sprintf("password=%q", pass))
		}
	}
	if extracted := extractedDetail(ev.ExtractedResults); extracted != "" {
		parts = append(parts, extracted)
	}
	return strings.Join(parts, " ")
}

func isLoginFinding(ev *output.ResultEvent) bool {
	for _, s := range append([]string{ev.TemplateID}, ev.Info.Tags.ToSlice()...) {
		s = strings.ToLower(s)
		if strings.Contains(s, "default-login") || strings.Contains(s, "weak-login") || s == "weak-credentials" || s == "weak-credential" {
			return true
		}
	}
	return false
}

func loginValues(values map[string]interface{}) (user, pass string, hasUser, hasPass bool) {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		value, ok := values[k].(string)
		if !ok {
			continue
		}
		key := strings.ToLower(k)
		switch {
		case key == "username" || key == "user" || key == "login" || strings.HasSuffix(key, "_user") || strings.HasSuffix(key, "_username"):
			if !hasUser {
				user, hasUser = value, true
			}
		case key == "password" || key == "pass" || key == "passwd" || key == "pwd" || strings.HasSuffix(key, "_pass") || strings.HasSuffix(key, "_password"):
			if !hasPass {
				pass, hasPass = value, true
			}
		}
	}
	return
}

func requestLogin(raw string) (user, pass string, hasUser, hasPass bool) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if u, p, ok := req.BasicAuth(); ok {
		return u, p, true, true
	}
	values := map[string]interface{}{}
	add := func(v url.Values) {
		for k, vs := range v {
			if len(vs) == 1 {
				values[k] = vs[0]
			}
		}
	}
	add(req.URL.Query())
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		return
	}
	contentType := strings.ToLower(req.Header.Get("Content-Type"))
	if strings.Contains(contentType, "application/json") {
		_ = json.Unmarshal(body, &values)
	} else if strings.Contains(contentType, "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(body)); err == nil {
			add(form)
		}
	}
	return loginValues(values)
}

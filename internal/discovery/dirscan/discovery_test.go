package dirscan

import (
	"testing"

	"dddd-next/internal/discovery/httpprobe"
)

func TestPathDiscoveryRejectsSoftErrors(t *testing.T) {
	response := func(path, body string, status int) httpprobe.Response {
		return httpprobe.Response{URL: "http://fixture.invalid" + path, StatusCode: status, Body: body, ContentType: "text/html"}
	}
	missing := []httpprobe.Response{
		response("/.missing-one", "<html><title>Not found</title>Missing /.missing-one request 123</html>", 200),
		response("/.missing-two", "<html><title>Not found</title>Missing /.missing-two request 456</html>", 200),
	}
	login := response("/admin/", `<html><title>Administration</title><form><input name="username"><input type="password"></form></html>`, 200)
	for _, tc := range []struct {
		name      string
		candidate httpprobe.Response
		baselines []httpprobe.Response
		want      bool
	}{
		{"real-login", login, missing, true},
		{"dynamic-soft-404", response("/admin/", "<html><title>Not found</title>Missing /admin/ request 789</html>", 200), missing, false},
		{"wildcard-200", response("/admin/", "<html>Welcome</html>", 200), []httpprobe.Response{response("/miss1", "<html>Welcome</html>", 200), response("/miss2", "<html>Welcome</html>", 200)}, false},
		{"same-content-different-status", response("/admin/", "not found", 200), []httpprobe.Response{response("/a", "not found", 404), response("/b", "not found", 404)}, false},
		{"forbidden", response("/admin/", "Forbidden", 403), missing, false},
		{"not-found", response("/admin/", "Missing", 404), missing, false},
		{"redirect", response("/admin/", "<html>Login</html>", 302), missing, false},
		{"empty", response("/admin/", "", 200), missing, false},
		{"missing-baselines", login, nil, false},
		{"partial-baselines", login, missing[:1], false},
		{"failed-baseline", login, []httpprobe.Response{{}, missing[1]}, false},
		{"unstable-wildcard", login, []httpprobe.Response{response("/a", "random different missing contents", 200), response("/b", "another entirely unrelated error", 200)}, false},
		{"real-page-after-404", login, []httpprobe.Response{response("/a", "Missing", 404), response("/b", "Missing", 404)}, true},
		{"real-page-after-login-redirect", login, []httpprobe.Response{response("/a", "Login", 302), response("/b", "Login", 302)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsPathDiscovery(tc.candidate, tc.baselines); got != tc.want {
				t.Fatalf("IsPathDiscovery = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoveryPathsAreBoundedAndIndependent(t *testing.T) {
	paths := DiscoveryPaths(3)
	if len(paths) != 3 {
		t.Fatalf("paths = %v, want 3", paths)
	}
	first := paths[0]
	paths[0] = "/mutated"
	if DiscoveryPaths(1)[0] != first {
		t.Fatal("path list shares mutable state")
	}
	if len(DiscoveryPaths(0)) != 0 || len(DiscoveryPaths(-1)) != 0 {
		t.Fatal("non-positive budget must schedule no paths")
	}
	if got := len(DiscoveryPaths(100)); got != 12 {
		t.Fatalf("large budget must not expand built-in list, got %d", got)
	}
}

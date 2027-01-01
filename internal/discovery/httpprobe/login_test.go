package httpprobe

import (
	"strings"
	"testing"
)

func TestLoginEvidenceUsesFormStructure(t *testing.T) {
	for _, tc := range []struct {
		name, body, contentType string
		status                  int
		want                    bool
	}{
		{"username-password", `<form action="/session"><input name="username"><input type="password"></form>`, "text/html; charset=utf-8", 200, true},
		{"case-insensitive", `<FORM><INPUT TYPE="EMAIL"><INPUT TYPE="PASSWORD"></FORM>`, "text/html", 200, true},
		{"password-only-sign-in", `<form><input type="password"><button>Sign in</button></form>`, "text/html", 200, true},
		{"submit-input-sign-in", `<form><input type="password"><input type="submit" value="Sign in"></form>`, "text/html", 200, true},
		{"submit-input-register", `<form><input name="email"><input type="password"><input type="submit" value="Register"></form>`, "text/html", 200, false},
		{"chinese-sign-in", `<form><input type="password"><button>登录</button></form>`, "text/html", 200, true},
		{"login-with-help-links", `<form action="/login"><input name="username"><input type="password"><button>Sign in</button><a href="/reset">Forgot password?</a><a href="/register">Register</a></form>`, "text/html", 200, true},
		{"plain-login-text", `<html><title>Login documentation</title><p>Use a password to log in.</p></html>`, "text/html", 200, false},
		{"register", `<form action="/register"><input name="username"><input type="password"><button>Register</button></form>`, "text/html", 200, false},
		{"reset", `<form action="/reset-password"><input name="email"><input type="password"></form>`, "text/html", 200, false},
		{"new-password", `<form><input name="username"><input type="password" autocomplete="new-password"></form>`, "text/html", 200, false},
		{"change-password", `<form><input name="username"><input type="password"><input type="password"></form>`, "text/html", 200, false},
		{"disabled-password", `<form><input name="username"><input type="password" disabled></form>`, "text/html", 200, false},
		{"comment", `<!-- <form><input name="username"><input type="password"></form> -->`, "text/html", 200, false},
		{"script", `<script>const sample = '<form><input name="username"><input type="password"></form>'</script>`, "text/html", 200, false},
		{"unrelated-forms", `<form><input name="username"></form><form><input type="password"></form>`, "text/html", 200, false},
		{"register-and-login", `<form action="/register"><input name="username"><input type="password"></form><form action="/session"><input name="username"><input type="password"></form>`, "text/html", 200, true},
		{"json", `{"sample":"<form><input name='username'><input type='password'></form>"}`, "application/json", 200, false},
		{"error-page", `<form><input name="username"><input type="password"></form>`, "text/html", 404, false},
		{"sniff-html", `<html><body><form><input name="username"><input type="password"></form></body></html>`, "", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LoginEvidence(Response{Body: tc.body, ContentType: tc.contentType, StatusCode: tc.status})
			if (got != "") != tc.want {
				t.Fatalf("LoginEvidence = %q, want present=%v", got, tc.want)
			}
			if strings.Contains(got, "<input") {
				t.Fatalf("evidence must describe structure, not copy page fields: %q", got)
			}
		})
	}
}

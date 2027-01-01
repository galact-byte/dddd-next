package httpprobe

import (
	"net/http"
	"strings"

	"golang.org/x/net/html"
)

// LoginEvidence recognizes HTML login forms without submitting credentials or
// returning field values. JavaScript-only forms require a rendered DOM and are
// deliberately outside this response-only classifier.
func LoginEvidence(resp Response) string {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.Body == "" {
		return ""
	}
	contentType := strings.ToLower(resp.ContentType)
	if contentType == "" {
		contentType = http.DetectContentType([]byte(resp.Body))
	}
	if !strings.Contains(contentType, "text/html") && !strings.Contains(contentType, "application/xhtml+xml") {
		return ""
	}
	doc, err := html.Parse(strings.NewReader(resp.Body))
	if err != nil {
		return ""
	}
	var visit func(*html.Node) string
	visit = func(n *html.Node) string {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style" || hasAttr(n, "hidden")) {
			return ""
		}
		if n.Type == html.ElementNode && n.Data == "form" {
			if evidence := loginFormEvidence(n); evidence != "" {
				return evidence
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			if evidence := visit(child); evidence != "" {
				return evidence
			}
		}
		return ""
	}
	return visit(doc)
}

func loginFormEvidence(form *html.Node) string {
	var text strings.Builder
	text.WriteString(attr(form, "action") + " " + attr(form, "id") + " " + attr(form, "name") + " ")
	passwords, usernames := 0, 0
	newPassword := false
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "script" || n.Data == "style" || n.Data == "a" || hasAttr(n, "hidden") || hasAttr(n, "disabled") {
				return
			}
			if n.Data == "input" {
				switch strings.ToLower(attr(n, "type")) {
				case "submit", "button":
					text.WriteString(attr(n, "value") + " ")
				case "password":
					passwords++
					newPassword = newPassword || strings.EqualFold(attr(n, "autocomplete"), "new-password")
				case "", "text", "email", "tel":
					usernames++
				}
			}
		} else if n.Type == html.TextNode {
			text.WriteString(n.Data + " ")
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(form)
	if passwords != 1 || newPassword {
		return ""
	}
	label := strings.ToLower(text.String())
	for _, exclude := range []string{"register", "sign up", "signup", "sign-up", "reset", "forgot", "change-password", "change_password", "change password", "update-password", "set-password", "注册", "重置", "修改密码"} {
		if strings.Contains(label, exclude) {
			return ""
		}
	}
	if usernames > 0 {
		return "HTML 表单包含用户名/邮箱与密码输入框"
	}
	for _, login := range []string{"login", "log in", "signin", "sign in", "sign-in", "登录", "登入"} {
		if strings.Contains(label, login) {
			return "HTML 登录表单包含密码输入框"
		}
	}
	return ""
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, name string) bool {
	for _, a := range n.Attr {
		if a.Key == name {
			return true
		}
	}
	return false
}

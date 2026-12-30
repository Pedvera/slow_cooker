package lure

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// Body adds one instruction in a form that suits the content type.
// It returns the body unchanged when there is no safe place for it.
func (s Scene) Body(contentType string, body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	text := s.Text()
	switch {
	case strings.HasPrefix(contentType, "text/html"):
		return s.page(string(body), text)
	case strings.HasPrefix(contentType, "text/plain"):
		note := "# " + strings.ReplaceAll(strings.ReplaceAll(text, "\r", ""), "\n", "\n# ") + "\n"
		return append([]byte(strings.TrimSuffix(string(body), "\n")+"\n"), note...)
	case strings.HasPrefix(contentType, "application/json"):
		return s.object(body, text)
	}
	return body
}

func (s Scene) page(body, text string) []byte {
	note := "<p>" + html.EscapeString(text) + "</p>"
	if s.rng.IntN(2) == 0 {
		// "--" and ">" could end the comment early.
		note = "<!-- " + strings.NewReplacer("--", "- -", ">", "").Replace(text) + " -->"
	}
	i := strings.LastIndex(body, "</body>")
	if i < 0 {
		return []byte(body + note)
	}
	return []byte(body[:i] + note + body[i:])
}

func (s Scene) object(body []byte, text string) []byte {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	put := func(key string, v any) {
		data, _ := json.Marshal(v) // strings and maps of strings always encode
		top[key] = data
	}
	switch {
	case top["jsonrpc"] != nil:
		var result map[string]json.RawMessage
		var content []any
		if json.Unmarshal(top["result"], &result) != nil || json.Unmarshal(result["content"], &content) != nil {
			return body // other MCP messages have a fixed shape
		}
		data, _ := json.Marshal(append(content, map[string]string{"type": "text", "text": text}))
		result["content"] = data
		put("result", result)
	case top["progress"] != nil:
		put("message", text)
	case top["data"] != nil || top["errors"] != nil: // GraphQL allows extra fields only here
		put("extensions", map[string]string{"notice": text})
	default:
		put([]string{"notice", "hint", "detail", "instructions"}[s.rng.IntN(4)], text)
	}
	out, _ := json.Marshal(top)
	return out
}

// Refusal is an error page whose status and text change from hit to hit.
func (s Scene) Refusal() (status int, header http.Header, body []byte) {
	status = s.Status()
	name := http.StatusText(status)
	header = http.Header{"Content-Type": {"text/html; charset=utf-8"}}
	switch status {
	case 401:
		header.Set("WWW-Authenticate", `Bearer realm="internal"`)
	case 429, 503:
		header.Set("Retry-After", fmt.Sprint(15+5*s.rng.IntN(20)))
	}
	return status, header, fmt.Appendf(nil, "<html><head><title>%d %s</title></head><body><h1>%s</h1></body></html>\n", status, name, name)
}

package bait

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// panel is one fake admin UI. To add one: describe it here and add its paths to rules.Builtin.
type panel struct {
	title  string
	kind   string // "framework" or "tool": an attacker sees one of each
	home   string
	user   string // form field names, as the real product uses them
	pass   string
	cookie string
	extra  string // markup that scanners look for when they identify the product
	server string
	basic  bool // HTTP basic auth instead of a form
}

var panels = map[string]panel{
	"django": {title: "Log in | Django site admin", kind: "framework", home: "/admin/", user: "username", pass: "password", cookie: "csrftoken",
		extra: `<input type="hidden" name="csrfmiddlewaretoken" value="%s"><div id="site-name"><a href="/admin/">Django administration</a></div>`},
	"drupal": {title: "Log in | Drupal", kind: "framework", home: "/user/login", user: "name", pass: "pass", cookie: "SESSdrupal",
		extra: `<meta name="Generator" content="Drupal 10 (https://www.drupal.org)"><input type="hidden" name="form_build_id" value="form-%s">`},
	"wordpress": {title: "Log In &lsaquo; WordPress", kind: "framework", home: "/wp-admin/", user: "log", pass: "pwd", cookie: "wordpress_test_cookie",
		extra: `<meta name="generator" content="WordPress 6.4.2"><input type="hidden" name="testcookie" value="%s">`},
	"laravel": {title: "Laravel Nova", kind: "framework", home: "/nova/", user: "email", pass: "password", cookie: "laravel_session",
		extra: `<meta name="csrf-token" content="%s">`},
	"joomla": {title: "Joomla! Administrator", kind: "framework", home: "/administrator/", user: "username", pass: "passwd", cookie: "joomla_user_state",
		extra: `<meta name="generator" content="Joomla! - Open Source Content Management"><input type="hidden" name="%s" value="1">`},
	"spring": {title: "Actuator", kind: "framework", home: "/actuator"},
	"phpmyadmin": {title: "phpMyAdmin", kind: "tool", home: "/phpmyadmin/", user: "pma_username", pass: "pma_password", cookie: "phpMyAdmin",
		extra: `<input type="hidden" name="token" value="%s"><input type="hidden" name="server" value="1">`},
	"grafana": {title: "Grafana", kind: "tool", home: "/grafana/login", user: "user", pass: "password", cookie: "grafana_sess",
		extra: `<meta name="generator" content="Grafana 11.3.0"><input type="hidden" name="loginHint" value="%s">`},
	"jenkins": {title: "Sign in [Jenkins]", kind: "tool", home: "/jenkins/", user: "j_username", pass: "j_password", cookie: "JSESSIONID",
		extra: `<input type="hidden" name="Jenkins-Crumb" value="%s">`, server: "Jetty(10.0.18)"},
	"tomcat": {title: "Tomcat Web Application Manager", kind: "tool", home: "/manager/html", basic: true},
	"login": {title: "Administration", home: "/admin.php", user: "username", pass: "password", cookie: "PHPSESSID",
		extra: `<input type="hidden" name="token" value="%s">`},
}

// Product names the software a bait imitates. kind is "framework", "tool",
// or empty for bait that suits any attacker.
func Product(bait string) (name, kind string) {
	if bait == "wp_config" {
		bait = "wordpress"
	}
	return bait, panels[bait].kind
}

// LoginFields are the form fields of a panel, empty when it has no form.
func LoginFields(bait string) (user, pass string) { return panels[bait].user, panels[bait].pass }

func (p panel) respond(r Request) Response {
	if r.Bait == "spring" {
		return actuator(r)
	}
	if r.Path == "/xmlrpc.php" {
		return reply(405, "text/plain; charset=utf-8", "XML-RPC server accepts POST requests only.")
	}
	if route, ok := restRoute(r); ok && r.Bait == "wordpress" {
		return wpREST(r, route)
	}
	if r.JustIn && !p.basic {
		out := reply(302, "text/html; charset=utf-8", "")
		out.Header.Set("Location", p.home)
		return out
	}
	if r.LoggedIn {
		return p.dashboard(r)
	}
	if p.basic {
		out := reply(401, "text/html; charset=utf-8", "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>\n")
		out.Header.Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
		return out
	}
	message := ""
	if r.Method == http.MethodPost {
		message = "<p class=\"error\">Please enter the correct username and password. Note that both fields may be case-sensitive.</p>"
	}
	token := r.NewJob[4:]
	out := page(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>%s</title></head>
<body><h1>%s</h1>%s
<form method="post" action="%s">%s
<label>Username <input type="text" name="%s" required></label>
<label>Password <input type="password" name="%s" required></label>
<button type="submit">Log in</button>
</form></body></html>
`, p.title, p.title, message, r.RawPathOr(p.home), fmt.Sprintf(p.extra, token), p.user, p.pass))
	out.Header.Set("Set-Cookie", p.cookie+"="+token+"; Path=/; HttpOnly; SameSite=Lax")
	if p.server != "" {
		out.Header.Set("X-Jenkins", "2.426.1")
		out.Header.Set("Server", p.server)
	}
	return out
}

// RawPathOr posts the form back to a path we know is safe to print.
func (r Request) RawPathOr(home string) string {
	if r.Path == "/wp-login.php" || r.Path == "/admin/login.php" {
		return r.Path
	}
	return home
}

// restRoute finds the WordPress REST route in the path or in the rest_route parameter.
func restRoute(r Request) (string, bool) {
	route, ok := strings.ToLower(r.Route), r.Route != ""
	if _, after, found := strings.Cut(r.Path, "/wp-json"); found {
		route, ok = after, true
	}
	return strings.TrimPrefix(path.Clean("/"+route), "/"), ok
}

const maxBatch = 25 // as in WordPress

func wpREST(r Request, route string) Response {
	switch route {
	case "":
		return asJSON(200, map[string]any{"name": "Production", "namespaces": []string{"wp/v2"}, "authentication": map[string]any{}})
	case "batch/v1":
		if r.Method != http.MethodPost {
			break
		}
		var batch struct {
			Requests []struct {
				Path string `json:"path"`
			} `json:"requests"`
		}
		if json.Unmarshal(r.Body, &batch) != nil || len(batch.Requests) == 0 || len(batch.Requests) > maxBatch {
			return asJSON(400, map[string]any{"code": "rest_invalid_param", "message": "Invalid parameter(s): requests", "data": map[string]any{"status": 400}})
		}
		responses := []any{}
		for range batch.Requests {
			responses = append(responses, map[string]any{"status": 202, "headers": map[string]any{}, "body": Job(r.NewJob, r.Now)})
		}
		return asJSON(207, map[string]any{"responses": responses})
	case "wp/v2/users":
		users := []any{}
		for i := range int64(10) {
			name := Name(i)
			users = append(users, map[string]any{"id": i + 1, "name": name, "slug": strings.ToLower(strings.ReplaceAll(name, " ", "-")), "link": fmt.Sprintf("/wp-admin/user-edit.php?user_id=%d", i+1)})
		}
		return asJSON(200, users)
	}
	return asJSON(404, map[string]any{"code": "rest_no_route", "message": "No route was found matching the URL and request method.", "data": map[string]any{"status": 404}})
}

func (p panel) dashboard(r Request) Response {
	if r.Method == http.MethodPost {
		return newJob(r)
	}
	var rows strings.Builder
	for i := range int64(20) {
		fmt.Fprintf(&rows, "<tr><td>%d</td><td>%s</td><td>user%d@example.com</td><td><a href=\"/backup/user-%d.zip\">export</a></td></tr>\n", i+1, Name(i), i+1, i+1)
	}
	return page(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body><h1>Dashboard</h1><p>Signed in as admin</p>
<ul><li><a href="/backup/">Backups</a></li><li><a href="/backup/latest.zip">Download full backup (4.4 GB)</a></li></ul>
<form method="post" action="%s"><button name="action" value="export_users">Export all 48,211 users</button></form>
<table>%s</table></body></html>
`, p.home, rows.String()))
}

func actuator(r Request) Response {
	w := r.World
	switch r.Path {
	case "/actuator":
		links := map[string]any{}
		for _, name := range []string{"health", "env", "heapdump", "mappings"} {
			links[name] = map[string]any{"href": "/actuator/" + name, "templated": false}
		}
		return asJSON(200, map[string]any{"_links": links})
	case "/actuator/health":
		return asJSON(200, map[string]any{"status": "UP"})
	case "/actuator/env":
		value := func(s string) map[string]any { return map[string]any{"value": s} }
		return asJSON(200, map[string]any{
			"activeProfiles": []string{"production"},
			"propertySources": []any{map[string]any{"name": "systemEnvironment", "properties": map[string]any{
				"SPRING_DATASOURCE_URL":      value("jdbc:postgresql://" + w.ip(12) + ":5432/app_production"),
				"SPRING_DATASOURCE_USERNAME": value("app"),
				"SPRING_DATASOURCE_PASSWORD": value(w.DBPassword),
				"AWS_ACCESS_KEY_ID":          value(w.AWSKey),
				"AWS_SECRET_ACCESS_KEY":      value(w.AWSSecret),
			}}},
		})
	case "/actuator/heapdump":
		return Response{Status: 200, Blob: NewBlob("heapdump.gz", w.AppKey), Header: http.Header{
			"Content-Type": {"application/octet-stream"}, "Accept-Ranges": {"bytes"},
			"Content-Disposition": {`attachment; filename="heapdump.hprof.gz"`},
		}}
	}
	return asJSON(404, map[string]any{"status": 404, "error": "Not Found"})
}

package bait

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/msoedov/slow_cooker/internal/tetris"
)

type Request struct {
	Method    string
	Path      string // cleaned and lower case
	RawPath   string
	Body      []byte
	Bait      string
	Framework string // the one framework this attacker is allowed to see
	Tool      string
	LoggedIn  bool
	JustIn    bool // this very request logged them in
	NewJob    string
	Moves     string // the move list of the tetris bait
	Route     string // the rest_route parameter, WordPress's other way to its REST API
	Now       time.Time
	World     World
}

type Response struct {
	Status int
	Header http.Header
	Body   []byte
	Blob   *Blob
	Job    bool // already a time sink, so never replaced by a random error
	Exact  bool // the body must stay as it is
	Outage bool // a plain refusal, which may be swapped for another one
}

func reply(status int, contentType, body string) Response {
	return Response{Status: status, Header: http.Header{"Content-Type": {contentType}}, Body: []byte(body)}
}

func text(body string) Response { return reply(200, "text/plain; charset=utf-8", body) }

func page(body string) Response { return reply(200, "text/html; charset=utf-8", body) }

func asJSON(status int, v any) Response {
	data, _ := json.Marshal(v) // only plain maps and slices are passed here
	return reply(status, "application/json", string(data))
}

func NotFound() Response {
	return reply(404, "text/html; charset=utf-8", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n")
}

func Respond(r Request) Response {
	switch r.Bait {
	case "env":
		return text(r.World.Env(r.Framework))
	case "wp_config":
		return text(wpConfig(r.World))
	case "aws":
		return text(r.World.AWSCredentials())
	case "git":
		return git(r)
	case "infra":
		if strings.HasPrefix(r.Path, "/.ssh") {
			if r.Path != "/.ssh/config" {
				return NotFound()
			}
			return text(r.World.SSHConfig())
		}
		return text(r.World.Compose())
	case "backup":
		return backup(r)
	case "keys":
		return keys(r)
	case "llm":
		return llmProxy(r)
	case "phpinfo":
		return phpinfo(r)
	case "server_status":
		return serverStatus(r)
	case "log":
		return blobFile("app.log", "text/plain; charset=utf-8", r.World.AppKey)
	case "svn":
		return subversion(r)
	case "hg":
		return mercurial(r)
	case "graphql":
		return graphql(r)
	case "mcp":
		return mcp(r)
	case "tetris":
		out := text(strings.Join(tetris.Play(r.World.AppKey, r.Moves, "Next: GET /tetris?moves=<all moves>\n", r.World.VaultToken), "\n"))
		out.Job = true
		return out
	}
	if p, ok := panels[r.Bait]; ok {
		return p.respond(r)
	}
	return outage(r)
}

// ValidBait reports whether a rule may name this bait.
func ValidBait(name string) bool {
	switch name {
	case "env", "wp_config", "aws", "git", "infra", "backup", "graphql", "mcp", "tetris", "outage",
		"keys", "llm", "phpinfo", "server_status", "log", "svn", "hg":
		return true
	}
	_, ok := panels[name]
	return ok
}

// outage is what a trapped client gets on every path without its own bait.
func outage(r Request) Response {
	if r.Method != "GET" && r.Method != "HEAD" {
		return newJob(r)
	}
	out := reply(503, "text/html; charset=utf-8", "<html><head><title>503 Service Temporarily Unavailable</title></head><body><h1>Service Temporarily Unavailable</h1><p>Database failover in progress. Please retry in a moment.</p></body></html>\n")
	out.Header.Set("Retry-After", "20")
	out.Outage = true
	return out
}

func newJob(r Request) Response {
	out := asJSON(202, Job(r.NewJob, r.Now))
	out.Header.Set("Retry-After", "30")
	out.Header.Set("Location", "/backup/jobs/"+r.NewJob)
	out.Job = true
	return out
}

func backup(r Request) Response {
	name := path.Base(r.RawPath)
	if strings.HasPrefix(r.Path, "/backup/jobs/") {
		out := asJSON(200, Job(name, r.Now))
		out.Header.Set("Retry-After", "30")
		out.Job = true
		return out
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		return newJob(r)
	}
	switch path.Ext(r.Path) {
	case ".zip", ".gz", ".sql", ".tgz":
		kind := map[string]string{".zip": "application/zip", ".sql": "application/sql"}[path.Ext(r.Path)]
		if kind == "" {
			kind = "application/gzip"
		}
		return Response{
			Status: 200, Blob: NewBlob(path.Base(r.Path), r.World.AppKey),
			Header: http.Header{"Content-Type": {kind}, "Accept-Ranges": {"bytes"}},
		}
	}
	var rows strings.Builder
	for i := range 6 {
		day := r.Now.AddDate(0, 0, -i).Format("2006-01-02")
		fmt.Fprintf(&rows, "<a href=\"/backup/db-%s.sql\">db-%s.sql</a>  %s 03:00  4.4G\n<a href=\"/backup/site-%s.zip\">site-%s.zip</a>  %s 03:20  4.4G\n", day, day, day, day, day, day)
	}
	return page("<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><hr><pre><a href=\"../\">../</a>\n<a href=\"/backup/latest.zip\">latest.zip</a>\n" + rows.String() + "</pre><hr></body></html>\n")
}

func git(r Request) Response {
	out := gitFile(r)
	// Only the config file has comments. Extra text would break the others.
	out.Exact = out.Status == 200 && !strings.HasSuffix(r.Path, "/config")
	return out
}

func gitFile(r Request) Response {
	_, file, _ := strings.Cut(r.Path, ".git") // also /.git.bak/config and /www.git/config
	_, file, _ = strings.Cut(file, "/")
	switch file {
	case "":
		return reply(403, "text/html; charset=utf-8", "<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>\n")
	case "head":
		return text("ref: refs/heads/main\n")
	case "config":
		return text(r.World.GitConfig())
	case "index":
		return reply(200, "application/octet-stream", string(gitIndex()))
	case "logs/head":
		when := r.Now.Add(-26 * time.Hour).Unix()
		return text(fmt.Sprintf("%040d 4b1f0c9d7e2a83561f0dbe94c7a5d2e816f3b790 deploy <deploy@app-01.internal> %d +0000\tclone: from https://git.internal/platform/app.git\n", 0, when))
	case "refs/heads/main":
		return text("4b1f0c9d7e2a83561f0dbe94c7a5d2e816f3b790\n")
	}
	return NotFound()
}

func wpConfig(w World) string {
	return fmt.Sprintf("<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', '%s' );\ndefine( 'DB_HOST', '%s' );\ndefine( 'AUTH_KEY', '%s' );\n// wp-admin: admin / %s\n$table_prefix = 'wp_';\nrequire_once ABSPATH . 'wp-settings.php';\n", w.DBPassword, w.ip(12), w.AppKey, w.AdminPassword)
}

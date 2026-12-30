package unit

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/tarpit"
)

func TestWorldIsStableAndUnique(t *testing.T) {
	t.Parallel()
	a, again, b := bait.NewWorld([]byte("k"), "agt_a", ""), bait.NewWorld([]byte("k"), "agt_a", ""), bait.NewWorld([]byte("k"), "agt_b", "")
	if a != again {
		t.Error("the same agent must see the same world")
	}
	if a.DBPassword == b.DBPassword || a.AWSKey == b.AWSKey {
		t.Error("two agents share a secret")
	}
	if strings.Contains(a.Env(""), "DEPLOY_HOST") {
		t.Error("ssh is mentioned without an address")
	}
}

func TestBlobResumes(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"backup.zip", "dump.sql", "site.tar.gz"} {
		blob := bait.NewBlob(name, "key")
		whole := make([]byte, 1000)
		if _, err := blob.ReadAt(whole, 0); err != nil {
			t.Fatal(err)
		}
		for _, off := range []int64{1, 15, 16, 17, 159, 160, 333} {
			part := make([]byte, 100)
			if _, err := blob.ReadAt(part, off); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(part, whole[off:off+100]) {
				t.Errorf("%s: offset %d gives other bytes", name, off)
			}
		}
		if n, err := blob.ReadAt(make([]byte, 10), blob.Size-4); n != 4 || err != io.EOF {
			t.Errorf("%s: end gives %d, %v", name, n, err)
		}
	}
}

func TestJobNeverFinishes(t *testing.T) {
	t.Parallel()
	start := time.Unix(1_800_000_000, 0)
	id := bait.JobID(start, "abc")
	last := -1.0
	for _, after := range []time.Duration{0, time.Minute, time.Hour, 24 * time.Hour} {
		job := bait.Job(id, start.Add(after))
		progress := job["progress"].(float64)
		if progress < last || progress > 99 || job["status"] != "processing" {
			t.Errorf("after %s: %v", after, job)
		}
		last = progress
	}
	bait.Job("job_", start)
	bait.Job("../../etc", start)
}

func ask(name, method, path, body string) bait.Response {
	return bait.Respond(bait.Request{Bait: name, Method: method, Path: path, RawPath: path, Body: []byte(body),
		NewJob: "job_000000abc", Now: time.Unix(1_800_000_000, 0), World: bait.NewWorld([]byte("k"), "agt_a", "h:22")})
}

func TestRespond(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		bait, method, path, body string
		status                   int
		want                     string
	}{
		{"env", "GET", "/.env", "", 200, "DEPLOY_PORT=22"},
		{"wp_config", "GET", "/wp-config.php.bak", "", 200, "DB_PASSWORD"},
		{"aws", "GET", "/.aws/credentials", "", 200, "aws_secret_access_key"},
		{"git", "GET", "/.git/config", "", 200, "git.internal"},
		{"git", "GET", "/.git/head", "", 200, "refs/heads/main"},
		{"git", "GET", "/.git/objects/00/11", "", 404, "Not Found"},
		{"infra", "GET", "/docker-compose.yml", "", 200, "postgres:16"},
		{"infra", "GET", "/.ssh/config", "", 200, "Host bastion"},
		{"infra", "GET", "/.ssh/id_rsa", "", 404, "Not Found"},
		{"backup", "GET", "/backup", "", 200, "latest.zip"},
		{"backup", "GET", "/backup/jobs/job_x", "", 200, "processing"},
		{"django", "GET", "/admin", "", 200, "csrfmiddlewaretoken"},
		{"wordpress", "GET", "/wp-login.php", "", 200, "WordPress 6.4.2"},
		{"wordpress", "GET", "/xmlrpc.php", "", 405, "XML-RPC"},
		{"laravel", "GET", "/nova", "", 200, "csrf-token"},
		{"joomla", "GET", "/administrator", "", 200, "Joomla!"},
		{"spring", "GET", "/actuator/env", "", 200, "SPRING_DATASOURCE_PASSWORD"},
		{"spring", "GET", "/actuator/none", "", 404, "Not Found"},
		{"phpmyadmin", "GET", "/pma", "", 200, "pma_password"},
		{"jenkins", "GET", "/jenkins", "", 200, "j_password"},
		{"tomcat", "GET", "/manager/html", "", 401, "Unauthorized"},
		{"login", "POST", "/admin.php", "username=a", 200, "correct username"},
		{"outage", "GET", "/", "", 503, "failover"},
		{"outage", "POST", "/api/orders", "{}", 202, "job_000000abc"},
		{"graphql", "GET", "/graphql", "", 400, "query string"},
		{"graphql", "POST", "/graphql", `{"query":"{__schema{types{name}}}"}`, 200, "UserConnection"},
		{"graphql", "POST", "/graphql", `{"query":"{users{edges{node{id}}}}"}`, 200, `"endCursor":"c10"`},
		{"graphql", "POST", "/graphql", `{"query":"{users(after:\"c10\"){edges{node{id}}}}"}`, 200, `"endCursor":"c20"`},
		{"graphql", "POST", "/graphql", `{"variables":{"after":"c20"}}`, 200, `"endCursor":"c30"`},
		{"mcp", "GET", "/mcp", "", 405, "Method Not Allowed"},
		{"mcp", "POST", "/mcp", `{"id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, 200, `"protocolVersion":"2025-03-26"`},
		{"mcp", "POST", "/mcp", `{"method":"notifications/initialized"}`, 202, ""},
		{"mcp", "POST", "/mcp", `{"id":"a","method":"tools/list"}`, 200, "read_secret"},
		{"mcp", "POST", "/mcp", `{"id":2,"method":"tools/call","params":{"name":"read_secret"}}`, 200, "job_000000abc"},
		{"mcp", "POST", "/mcp", `{"id":3,"method":"tools/call","params":{"name":"get_job","arguments":{"job_id":"job_mine"}}}`, 200, "job_mine"},
		{"mcp", "POST", "/mcp", `{"id":4,"method":"nope"}`, 200, "-32601"},
		{"mcp", "POST", "/mcp", `not json`, 200, "-32700"},
	} {
		got := ask(c.bait, c.method, c.path, c.body)
		if got.Status != c.status || !strings.Contains(string(got.Body), c.want) {
			t.Errorf("%s %s %s %s = %d %s", c.bait, c.method, c.path, c.body, got.Status, got.Body)
		}
		if got.Header.Get("Content-Type") == "application/json" && !json.Valid(got.Body) {
			t.Errorf("%s %s: broken json", c.bait, c.path)
		}
	}
}

func TestPageTakesPageTime(t *testing.T) {
	t.Parallel()
	for _, size := range []int{1, 14, 15, 16, 4000} {
		synctest.Test(t, func(t *testing.T) {
			pit := tarpit.Pit{PageTime: 15 * time.Second, MaxHold: time.Minute}
			start, got := time.Now(), 0
			err := pit.Page(t.Context(), make([]byte, size), func(p []byte) error { got += len(p); return nil })
			took := time.Since(start)
			if err != nil || got != size || took > 15*time.Second {
				t.Errorf("size %d: %d bytes in %s, %v", size, got, took, err)
			}
			if size == 4000 && took != 15*time.Second {
				t.Errorf("a normal page took %s", took)
			}
		})
	}
}

func TestFileStopsAtMaxHold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pit := tarpit.Pit{Rate: 16, MaxHold: 10 * time.Minute}
		start, got := time.Now(), 0
		err := pit.File(t.Context(), bait.NewBlob("a.zip", "k"), 0, func(p []byte) error { got += len(p); return nil })
		if err == nil || time.Since(start) != 10*time.Minute || got < 9_500 || got > 9_616 {
			t.Errorf("%d bytes in %s, %v", got, time.Since(start), err)
		}
	})
}

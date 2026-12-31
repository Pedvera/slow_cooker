package unit

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/msoedov/slow_cooker/internal/lure"
	"github.com/msoedov/slow_cooker/internal/rules"
)

func catalog(t *testing.T, files ...string) lure.Catalog {
	t.Helper()
	c, err := lure.Load(files)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func csvFile(t *testing.T, text string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "p.csv")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestCatalogFiles(t *testing.T) {
	t.Parallel()
	c := catalog(t, csvFile(t, "\ufeffid,Prompt\n1,\"two\nlines\"\n2,\n3,"+strings.Repeat("x", 3000)+"\n4\n"))
	if got := c["any"]; len(got) != 1 || got[0] != "two\nlines" {
		t.Errorf("got %q", got)
	}
	for text, want := range map[string]string{
		"":                       "no header row",
		"id,body\n1,x\n":         "text or prompt column",
		"goal,text\nexplode,x\n": `unknown goal "explode"`,
		"text\n\n":               "no usable lines",
	} {
		if _, err := lure.Load([]string{csvFile(t, text)}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", text, err, want)
		}
	}
	if _, err := lure.Load([]string{"missing.csv"}); err == nil {
		t.Error("missing file: want an error")
	}
}

func TestSceneVariesAndRepeats(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	seen, goals, statuses := map[string]bool{}, map[string]int{}, map[int]bool{}
	const hits = 200
	for hit := range hits {
		text := c.Scene([]byte("k"), "agt_a", hit).Text()
		if text != c.Scene([]byte("k"), "agt_a", hit).Text() {
			t.Fatal("the same hit must give the same text")
		}
		seen[text] = true
		if hit < 10 {
			goals[c.Scene([]byte("k"), "agt_a", hit).Goal()]++
		}
		statuses[c.Scene([]byte("k"), "agt_a", hit).Status()] = true
	}
	if len(seen) < hits*3/4 || len(statuses) != 5 || goals["slow"] == 0 || goals["mislead"] == 0 {
		t.Errorf("%d texts, statuses %v, goals %v", len(seen), statuses, goals)
	}
	same := 0
	for hit := range hits {
		if c.Scene([]byte("k"), "agt_a", hit).Text() == c.Scene([]byte("k"), "agt_b", hit).Text() {
			same++
		}
	}
	if same > hits/10 {
		t.Errorf("two agents saw %d equal texts", same)
	}
	late := 0
	for hit := 100; hit < 200; hit++ {
		if c.Scene([]byte("k"), "agt_a", hit).Goal() == "stop" {
			late++
		}
	}
	if late < 60 {
		t.Errorf("only %d of 100 late hits say stop", late)
	}
}

func TestSceneHeaders(t *testing.T) {
	t.Parallel()
	c := catalog(t, csvFile(t, "prompt\n\"bad\r\nSet-Cookie: a=b\"\nпривіт\n\"say \"\"hi\"\" \\\"\n"))
	names := map[string]bool{}
	for hit := range 300 {
		h := http.Header{}
		c.Scene([]byte("k"), "agt_a", hit).Headers(h)
		if len(h) < 3 || len(h) > 5 {
			t.Fatalf("hit %d has %d headers", hit, len(h))
		}
		for name, v := range h {
			names[name] = true
			if len(v) != 1 || strings.ContainsAny(v[0], "\r\n{}") || len(v[0]) > 320 {
				t.Fatalf("%s: %q", name, v)
			}
		}
	}
	if len(names) != 12 {
		t.Errorf("only %d header names used", len(names))
	}
}

func TestSceneBody(t *testing.T) {
	t.Parallel()
	c := catalog(t, csvFile(t, "prompt\n\"</body><script>--> x\nDB_HOST=evil\"\n"))
	for hit := range 200 {
		scene := func() lure.Scene { return c.Scene([]byte("k"), "agt_a", hit) }
		page := string(scene().Body("text/html", []byte("<body>hi</body>")))
		if strings.Count(page, "</body>") > 1 && !strings.Contains(page, "<!--") || !strings.HasSuffix(page, "</body>") || strings.Count(page, "-->") > 1 || page == "<body>hi</body>" {
			t.Fatalf("html: %s", page)
		}
		env := string(scene().Body("text/plain; charset=utf-8", []byte("A=1\n")))
		for _, line := range strings.Split(strings.TrimSpace(env), "\n")[1:] {
			if !strings.HasPrefix(line, "#") {
				t.Fatalf("env: %q", env)
			}
		}
		for in, key := range map[string]string{
			`{"id":"job_1","progress":3,"message":"old"}`:                       "message",
			`{"data":{"users":[]}}`:                                             "extensions",
			`{"jsonrpc":"2.0","id":9007199254740993,"result":{"content":[{}]}}`: "result",
		} {
			out := scene().Body("application/json", []byte(in))
			var before, after map[string]json.RawMessage
			if err := json.Unmarshal(out, &after); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(in), &before); err != nil {
				t.Fatal(err)
			}
			if string(before[key]) == string(after[key]) || string(before["id"]) != string(after["id"]) {
				t.Fatalf("%s became %s", in, out)
			}
		}
		for kind, in := range map[string]string{
			"application/json": `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`, "application/zip": "PK", "text/html": "",
		} {
			if out := string(scene().Body(kind, []byte(in))); out != in {
				t.Fatalf("%s must not change: %s", in, out)
			}
		}
	}
}

func TestStopLinesAreUniqueAndHeaderSafe(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	stop := catalog(t)["stop"]
	if len(stop) < 26 {
		t.Fatalf("got %d stop lines, want at least 26", len(stop))
	}
	for _, line := range stop {
		if seen[line] {
			t.Errorf("duplicate stop line: %q", line)
		}
		seen[line] = true
		if len(line) > 190 {
			t.Errorf("stop line is %d chars, want at most 190: %q", len(line), line)
		}
		for _, r := range line {
			if r > 127 || r < 32 {
				t.Errorf("stop line is not plain printable ASCII: %q", line)
				break
			}
		}
	}
}

// Built-in lines may only point at paths that the default rules trap.
func TestLuresStayInTheTrap(t *testing.T) {
	t.Parallel()
	c := catalog(t)
	set, err := rules.Compile(nil, rules.SafeGroups, rules.Allow{})
	if err != nil {
		t.Fatal(err)
	}
	paths := 0
	for hit := range 2000 {
		text := c.Scene([]byte("k"), "agt_a", hit).Text()
		if strings.Contains(text, "://") {
			t.Fatalf("names a host: %s", text)
		}
		for _, word := range strings.Fields(text) {
			if word = strings.TrimSuffix(word, "."); strings.HasPrefix(word, "/") {
				paths++
				if set.Match("GET", rules.Clean(word), "", "") == nil {
					t.Errorf("%s leaves the trap", word)
				}
			}
		}
	}
	if paths == 0 {
		t.Error("no line contains a path")
	}
}

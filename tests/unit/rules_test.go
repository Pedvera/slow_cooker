package unit

import (
	"net/netip"
	"testing"

	"github.com/msoedov/slow_cooker/internal/rules"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	custom := []rules.Rule{
		{ID: "mine", Path: []string{"/wp-login.php"}, Method: []string{"POST"}, Bait: "login"},
		{ID: "bot", Path: []string{"/api/*"}, UserAgent: []string{"*EvilBot*"}, Bait: "outage"},
	}
	set, err := rules.Compile(custom, rules.SafeGroups, rules.Allow{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, uri, ua, want string }{
		{"GET", "/", "Mozilla", ""},
		{"GET", "/admin/", "Mozilla", ""},
		{"GET", "/graphql", "Mozilla", ""},
		{"GET", "/tetris", "Mozilla", "tetris"},
		{"GET", "/.env", "", "env"},
		{"GET", "/.ENV?x=1", "", "env"},
		{"GET", "/%2eenv", "", "env"},
		{"GET", "//api/../.env", "", "env"},
		{"GET", "/app/.env", "", "env"},
		{"GET", "/environment", "", ""},
		{"GET", "/repo/.git/config", "", "git"},
		{"GET", "/.github", "", ""},
		{"GET", "/.github/copilot-instructions.md", "", ""},
		{"GET", "/.env~", "", "env"},
		{"GET", "/.env1", "", "env"},
		{"GET", "/webroot/index.php/_environment", "", "env"},
		{"GET", "/old/.git", "", "git"},
		{"GET", "/.git.bak/config", "", "git"},
		{"GET", "/www.git/HEAD", "", "git"},
		{"GET", "/.git-credentials", "", "keys"},
		{"GET", "/.gitlab-ci.yml", "", "keys"},
		{"GET", "/.config/gcloud/application_default_credentials.json", "", "keys"},
		{"GET", "/.svn/wc.db", "", "svn"},
		{"GET", "/.hg/requires", "", "hg"},
		{"GET", "/grafana/login", "", "grafana"},
		{"GET", "/grafana", "", "grafana"},
		{"GET", "/grafana2", "", ""},
		{"GET", "/user/login", "", ""},
		{"GET", "/admin/phpinfo.php", "", "phpinfo"},
		{"GET", "/phpinfo.php~", "", "phpinfo"},
		{"GET", "/_profiler/open", "", "phpinfo"},
		{"GET", "/blog/what-is-phpinfo", "", ""},
		{"GET", "/server-status", "", "server_status"},
		{"GET", "/storage/logs/laravel.log", "", "laravel_log"},
		{"GET", "/litellm/config.yml", "", "llm_proxy"},
		{"GET", "/litellm", "", ""},
		{"POST", "/blog/wp-json/batch/v1", "", "wordpress"},
		{"POST", "/wp-json/batch%2Fv1", "", "wordpress"},
		{"POST", "/?rest_route=/batch/v1", "", "wp_query"},
		{"GET", "/index.php?a=1&rest_route=%2Fwp%2Fv2%2Fusers", "", "wp_query"},
		{"GET", "/?rest_routes=1", "", ""},
		{"GET", "/?q=rest_route", "", ""},
		{"GET", "/shop?rest_route=/", "", ""},
		{"GET", "/config.json", "", ""},
		{"GET", "/test.php", "", ""},
		{"GET", "/wp-login.php", "", "wordpress"},
		{"POST", "/wp-login.php", "", "mine"},
		{"GET", "/api/users", "evilbot/2", "bot"},
		{"GET", "/api/users", "Mozilla", ""},
		{"GET", "/about", "sqlmap/1.8", "scanner_ua"},
		{"GET", "/%zz", "", ""},
	} {
		got := ""
		if r := set.Match(c.method, rules.Clean(c.uri), rules.Query(c.uri), c.ua); r != nil {
			got = r.ID
		}
		if got != c.want {
			t.Errorf("%s %s (%s) = %q, want %q", c.method, c.uri, c.ua, got, c.want)
		}
	}
}

func TestCompileRejects(t *testing.T) {
	t.Parallel()
	for name, r := range map[string][]rules.Rule{
		"no id":         {{Path: []string{"/x"}}},
		"no matcher":    {{ID: "a"}},
		"everything":    {{ID: "a", Path: []string{"*"}}},
		"root":          {{ID: "a", Path: []string{"/*"}}},
		"star inside":   {{ID: "a", Path: []string{"/a/*/b"}}},
		"relative":      {{ID: "a", Path: []string{"env"}}},
		"caddy syntax":  {{ID: "a", Path: []string{"/x } respond 1"}}},
		"duplicate":     {{ID: "a", Path: []string{"/x"}}, {ID: "a", Path: []string{"/y"}}},
		"query alone":   {{ID: "a", Query: "x"}},
		"query syntax":  {{ID: "a", Path: []string{"/"}, Query: "x=1 }"}},
		"any client":    {{ID: "a", UserAgent: []string{"*"}}},
		"builtin clash": {{ID: "env", Path: []string{"/x"}}},
	} {
		if _, err := rules.Compile(r, rules.SafeGroups, rules.Allow{}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := rules.Compile(nil, []string{"nope"}, rules.Allow{}); err == nil {
		t.Error("unknown group: want an error")
	}
	if _, err := rules.Compile(nil, nil, rules.Allow{IP: []string{"300.1.1.1"}}); err == nil {
		t.Error("bad ip: want an error")
	}
}

func TestDrupalIsOptIn(t *testing.T) {
	t.Parallel()
	set, err := rules.Compile(nil, []string{"drupal"}, rules.Allow{})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/user/login": true, "/core/install.php": true, "/sites/default/settings.php": true,
		"/user/register": false, "/login": false,
	} {
		if got := set.Match("GET", rules.Clean(path), "", "Mozilla") != nil; got != want {
			t.Errorf("%s matched = %v, want %v", path, got, want)
		}
	}
}

func TestAllowed(t *testing.T) {
	t.Parallel()
	set, err := rules.Compile(nil, nil, rules.Allow{IP: []string{"10.0.0.0/8", "2001:db8::1"}, Path: []string{"/.well-known/*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ip, path string
		want     bool
	}{
		{"10.2.3.4", "/.env", true}, {"2001:db8::1", "/.env", true},
		{"1.1.1.1", "/.well-known/acme", true}, {"1.1.1.1", "/.env", false},
	} {
		if got := set.Allowed(netip.MustParseAddr(c.ip), c.path); got != c.want {
			t.Errorf("%s %s = %v", c.ip, c.path, got)
		}
	}
}

func BenchmarkMatchMiss(b *testing.B) {
	set, err := rules.Compile(nil, rules.SafeGroups, rules.Allow{})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		set.Match("GET", rules.Clean("/products/42?ref=home"), "ref=home", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	}
}

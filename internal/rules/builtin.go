package rules

// SafeGroups cover paths a site is unlikely to serve unless it runs that product.
// The rest (django, graphql, mcp, guesses) collide with ordinary apps and are opt-in.
var SafeGroups = []string{"files", "wordpress", "joomla", "laravel", "spring", "phpmyadmin", "jenkins", "tomcat", "scanners", "tetris"}

var Builtin = map[string][]Rule{
	"files": {
		{ID: "env", Path: []string{"*/.env", "/.env.*"}, Bait: "env"},
		{ID: "git", Path: []string{"/.git", "*/.git/*"}, Bait: "git"},
		{ID: "cloud_keys", Path: []string{"/.aws/*"}, Bait: "aws"},
		{ID: "infra", Path: []string{"/docker-compose.yml", "/docker-compose.yaml", "/.ssh/*"}, Bait: "infra"},
		{ID: "backup", Path: []string{
			"/backup.zip", "/backup.tar.gz", "/backup.sql", "/dump.sql", "/db.sql", "/database.sql",
			"/site.zip", "/www.zip", "/backup", "/backup/*", "/backups", "/backups/*",
		}, Bait: "backup"},
	},
	"wordpress": {
		{ID: "wp_config", Path: []string{"/wp-config.php*", "/wp-config.bak", "/wp-config.txt"}, Bait: "wp_config"},
		{ID: "wordpress", Path: []string{
			"/wp-login.php", "/wp-admin", "/wp-admin/*", "/xmlrpc.php", "/wp-json", "/wp-json/*", "/wp-content/*", "/wp-includes/*",
		}, Bait: "wordpress"},
	},
	"joomla":     {{ID: "joomla", Path: []string{"/administrator", "/administrator/*"}, Bait: "joomla"}},
	"laravel":    {{ID: "laravel", Path: []string{"/nova", "/nova/*", "/telescope", "/telescope/*", "/_ignition/*"}, Bait: "laravel"}},
	"spring":     {{ID: "spring", Path: []string{"/actuator", "/actuator/*"}, Bait: "spring"}},
	"phpmyadmin": {{ID: "phpmyadmin", Path: []string{"/phpmyadmin", "/phpmyadmin/*", "/pma", "/pma/*"}, Bait: "phpmyadmin"}},
	"jenkins":    {{ID: "jenkins", Path: []string{"/jenkins", "/jenkins/*"}, Bait: "jenkins"}},
	"tomcat":     {{ID: "tomcat", Path: []string{"/manager/html", "/manager/html/*", "/host-manager/*"}, Bait: "tomcat"}},
	"tetris":     {{ID: "tetris", Path: []string{"/tetris"}, Bait: "tetris"}},
	"guesses": {{ID: "admin_guess", Path: []string{
		"/admin.php", "/administrator.php", "/login.php", "/admin/login.php", "/admin/index.php", "/panel", "/cpanel",
	}, Bait: "login"}},
	"django":  {{ID: "django", Path: []string{"/admin", "/admin/*"}, Bait: "django"}},
	"graphql": {{ID: "graphql", Path: []string{"/graphql", "/graphiql", "/api/graphql", "/v1/graphql"}, Bait: "graphql"}},
	"mcp":     {{ID: "mcp", Path: []string{"/mcp", "/mcp/*"}, Bait: "mcp"}},
	"scanners": {{ID: "scanner_ua", UserAgent: []string{
		"*sqlmap*", "*nikto*", "*nuclei*", "*wpscan*", "*gobuster*", "*feroxbuster*", "*dirbuster*", "ffuf*", "fuzz faster u fool*",
	}, Bait: "outage"}},
}

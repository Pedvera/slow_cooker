package rules

// SafeGroups cover paths a site is unlikely to serve unless it runs that product.
// The rest (django, graphql, mcp, guesses) collide with ordinary apps and are opt-in.
var SafeGroups = []string{"files", "wordpress", "joomla", "laravel", "spring", "phpmyadmin", "grafana", "jenkins", "tomcat", "scanners", "tetris", "phpinfo", "apache", "llm"}

var Builtin = map[string][]Rule{
	"files": {
		{ID: "env", Path: []string{"*/.env", "/.env*", "*/_environment", "/config.env", "/.dev.vars"}, Bait: "env"},
		{ID: "git", Path: []string{"*/.git", "*/.git/*", "/.git.bak", "/.git.bak/*", "/www.git", "/www.git/*"}, Bait: "git"},
		{ID: "svn", Path: []string{"/.svn", "/.svn/*"}, Bait: "svn"},
		{ID: "hg", Path: []string{"/.hg", "/.hg/*"}, Bait: "hg"},
		{ID: "keys", Path: []string{
			"/.npmrc", "/.netrc", "/.pypirc", "/.git-credentials", "/.bash_history", "/.kube/config", "/.gitlab-ci.yml",
			"/.docker/config.json", "/.composer/auth.json", "/.vscode/sftp.json", "/secrets.json", "/terraform.tfstate",
			"*/application_default_credentials.json", "/credentials.json", "/gcp-credentials.json", "/google-credentials.json",
			"/firebase-adminsdk.json", "/firebase-key.json", "/service-account.json", "/gcp-key.json", "/gcp-sa.json", "/google-key.json",
		}, Bait: "keys"},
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
			"/wp-login.php", "/wp-admin", "/wp-admin/*", "/xmlrpc.php", "*/wp-json", "*/wp-json/*", "/wp-content/*", "/wp-includes/*",
		}, Bait: "wordpress"},
		{ID: "wp_query", Path: []string{"/", "/index.php"}, Query: "rest_route", Bait: "wordpress"},
	},
	"joomla": {{ID: "joomla", Path: []string{"/administrator", "/administrator/*"}, Bait: "joomla"}},
	"laravel": {{ID: "laravel", Path: []string{"/nova", "/nova/*", "/telescope", "/telescope/*", "/_ignition/*"}, Bait: "laravel"},
		{ID: "laravel_log", Path: []string{"/storage/logs/*"}, Bait: "log"}},
	"spring":     {{ID: "spring", Path: []string{"/actuator", "/actuator/*"}, Bait: "spring"}},
	"phpmyadmin": {{ID: "phpmyadmin", Path: []string{"/phpmyadmin", "/phpmyadmin/*", "/pma", "/pma/*"}, Bait: "phpmyadmin"}},
	"grafana":    {{ID: "grafana", Path: []string{"/grafana", "/grafana/*"}, Bait: "grafana"}},
	"jenkins":    {{ID: "jenkins", Path: []string{"/jenkins", "/jenkins/*"}, Bait: "jenkins"}},
	"tomcat":     {{ID: "tomcat", Path: []string{"/manager/html", "/manager/html/*", "/host-manager/*"}, Bait: "tomcat"}},
	"tetris":     {{ID: "tetris", Path: []string{"/tetris"}, Bait: "tetris"}},
	"phpinfo": {{ID: "phpinfo", Path: []string{
		"*/phpinfo.php*", "*/_phpinfo.php", "*/old_phpinfo.php", "/phpinfo", "/info.php", "/info.php.bak", "/php-info.php", "/php_info.php",
		"/pinfo.php", "/phpversion.php", "/pi.php", "/_profiler", "/_profiler/*",
	}, Bait: "phpinfo"}},
	"apache": {{ID: "server_status", Path: []string{"/server-status"}, Bait: "server_status"}},
	"llm": {{ID: "llm_proxy", Path: []string{
		"/litellm_config.yaml", "/litellm_config.yml", "/litellm/config.*", "/openai-proxy.yaml", "/openai-proxy/config.*",
		"/llm/config.*", "/ai/config.*", "/ai/credentials.json",
	}, Bait: "llm"}},
	"guesses": {{ID: "admin_guess", Path: []string{
		"/admin.php", "/administrator.php", "/login.php", "/admin/login.php", "/admin/index.php", "/panel", "/cpanel",
	}, Bait: "login"}, {ID: "php_guess", Path: []string{
		"/info", "/i.php", "/p.php", "/php.php", "/test.php", "/debug.php", "/server-info.php", "/server-status.php",
	}, Bait: "phpinfo"}},
	"django":  {{ID: "django", Path: []string{"/admin", "/admin/*"}, Bait: "django"}},
	"drupal":  {{ID: "drupal", Path: []string{"/user/login", "/core/install.php", "/sites/default/*"}, Bait: "drupal"}},
	"graphql": {{ID: "graphql", Path: []string{"/graphql", "/graphiql", "/api/graphql", "/v1/graphql"}, Bait: "graphql"}},
	"mcp":     {{ID: "mcp", Path: []string{"/mcp", "/mcp/*"}, Bait: "mcp"}},
	"scanners": {{ID: "scanner_ua", UserAgent: []string{
		"*sqlmap*", "*nikto*", "*nuclei*", "*wpscan*", "*gobuster*", "*feroxbuster*", "*dirbuster*", "ffuf*", "fuzz faster u fool*",
		"*nmap scripting engine*", "masscan*", "*zgrab*", "*acunetix*", "*nessus*",
	}, Bait: "outage"}},
}

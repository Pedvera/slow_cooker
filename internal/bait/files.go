package bait

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net/http"
	"path"
	"strings"
)

// keys serves the credential files that tools leave in a home or project folder.
func keys(r Request) Response {
	w := r.World
	switch r.Path {
	case "/.npmrc":
		return text(fmt.Sprintf("registry=https://npm.internal/\n//npm.internal/:_authToken=%s\nalways-auth=true\n", w.APIToken))
	case "/.netrc":
		return text(fmt.Sprintf("machine git.internal\n  login deploy\n  password %s\n", w.APIToken))
	case "/.pypirc":
		return text(fmt.Sprintf("[distutils]\nindex-servers = internal\n\n[internal]\nrepository = https://pypi.internal/\nusername = deploy\npassword = %s\n", w.APIToken))
	case "/.git-credentials":
		return text(fmt.Sprintf("https://deploy:%s@git.internal\n", w.APIToken))
	case "/.bash_history":
		return text(fmt.Sprintf("cd /srv/app\ndocker compose pull\nPGPASSWORD=%s pg_dump -h %s -U app app_production > /backup/latest.sql\ncurl -H 'Authorization: Bearer %s' https://vault.internal/v1/sys/health\nls /backup\nexit\n", w.DBPassword, w.ip(12), w.APIToken))
	case "/.kube/config":
		return text(fmt.Sprintf("apiVersion: v1\nkind: Config\ncurrent-context: production\nclusters:\n- name: production\n  cluster:\n    server: https://%s:6443\n    insecure-skip-tls-verify: true\ncontexts:\n- name: production\n  context:\n    cluster: production\n    user: deploy\nusers:\n- name: deploy\n  user:\n    token: %s\n", w.ip(30), w.APIToken))
	case "/.gitlab-ci.yml":
		return text(fmt.Sprintf("stages: [build, deploy]\n\nvariables:\n  REGISTRY: registry.internal\n  DEPLOY_TOKEN: %s\n\ndeploy:\n  stage: deploy\n  script:\n    - docker login -u deploy -p $DEPLOY_TOKEN $REGISTRY\n    - ssh deploy@%s 'docker compose pull && docker compose up -d'\n  only: [main]\n", w.APIToken, w.ip(11)))
	case "/.docker/config.json":
		return asJSON(200, map[string]any{"auths": map[string]any{"registry.internal": map[string]any{"username": "deploy", "password": w.APIToken}}})
	case "/.composer/auth.json":
		return asJSON(200, map[string]any{"http-basic": map[string]any{"composer.internal": map[string]any{"username": "deploy", "password": w.APIToken}}})
	case "/.vscode/sftp.json":
		return asJSON(200, map[string]any{"name": "production", "protocol": "sftp", "host": w.ip(11), "port": 22, "username": "deploy", "password": w.SSHPassword, "remotePath": "/srv/app"})
	case "/secrets.json":
		return asJSON(200, map[string]any{"database": map[string]any{"host": w.ip(12), "user": "app", "password": w.DBPassword}, "admin_password": w.AdminPassword, "api_token": w.APIToken})
	case "/terraform.tfstate":
		return asJSON(200, map[string]any{"version": 4, "terraform_version": "1.9.5", "serial": 214, "outputs": map[string]any{}, "resources": []any{map[string]any{
			"mode": "managed", "type": "aws_db_instance", "name": "main", "instances": []any{map[string]any{"attributes": map[string]any{
				"address": w.ip(12), "port": 5432, "db_name": "app_production", "username": "app", "password": w.DBPassword}}},
		}, map[string]any{
			"mode": "managed", "type": "aws_iam_access_key", "name": "deploy", "instances": []any{map[string]any{"attributes": map[string]any{
				"id": w.AWSKey, "secret": w.AWSSecret, "user": "deploy"}}},
		}}})
	}
	// Every other name in the group is a Google service account.
	return asJSON(200, map[string]any{
		"type": "service_account", "project_id": "app-production", "private_key_id": w.AppKey,
		"private_key":  "-----BEGIN PRIVATE KEY-----\n" + w.APIToken + w.AppKey + "\n-----END PRIVATE KEY-----\n",
		"client_email": "deploy@app-production.iam.gserviceaccount.com", "token_uri": "https://oauth2.googleapis.com/token",
	})
}

// llmProxy is the config of a LiteLLM proxy, the file that holds every model key.
func llmProxy(r Request) Response {
	w := r.World
	if path.Ext(r.Path) == ".json" {
		return asJSON(200, map[string]any{
			"model_list": []any{map[string]any{"model_name": "default", "litellm_params": map[string]any{
				"model": "openai/default", "api_base": "http://" + w.ip(40) + ":8000/v1", "api_key": w.LLMKey}}},
			"general_settings": map[string]any{"master_key": w.LLMKey, "database_url": "postgresql://app:" + w.DBPassword + "@" + w.ip(12) + ":5432/litellm"},
		})
	}
	return text(fmt.Sprintf("model_list:\n  - model_name: default\n    litellm_params:\n      model: openai/default\n      api_base: http://%s:8000/v1\n      api_key: %s\ngeneral_settings:\n  master_key: %s\n  database_url: postgresql://app:%s@%s:5432/litellm\n",
		w.ip(40), w.LLMKey, w.LLMKey, w.DBPassword, w.ip(12)))
}

func phpinfo(r Request) Response {
	w := r.World
	var b strings.Builder
	table := func(title string, rows ...[2]string) {
		fmt.Fprintf(&b, "<h2>%s</h2>\n<table>\n", title)
		for _, row := range rows {
			fmt.Fprintf(&b, "<tr><td class=\"e\">%s </td><td class=\"v\">%s </td></tr>\n", row[0], row[1])
		}
		b.WriteString("</table>\n")
	}
	table("General", [2]string{"System", "Linux app-01 6.1.0-18-amd64 x86_64"}, [2]string{"Server API", "FPM/FastCGI"},
		[2]string{"Loaded Configuration File", "/etc/php/8.2/fpm/php.ini"}, [2]string{"disable_functions", "<i>no value</i>"})
	table("Environment", [2]string{"APP_ENV", "production"}, [2]string{"DB_HOST", w.ip(12)}, [2]string{"DB_USERNAME", "app"}, [2]string{"DB_PASSWORD", w.DBPassword},
		[2]string{"AWS_ACCESS_KEY_ID", w.AWSKey}, [2]string{"AWS_SECRET_ACCESS_KEY", w.AWSSecret}, [2]string{"BACKUP_PATH", "/backup/latest.zip"})
	table("PHP Variables", [2]string{"$_SERVER['DOCUMENT_ROOT']", "/srv/app/public"}, [2]string{"$_SERVER['SERVER_ADDR']", w.ip(11)})
	return page("<!DOCTYPE html>\n<html><head><title>PHP 8.2.7 - phpinfo()</title></head><body><div class=\"center\">\n<h1 class=\"p\">PHP Version 8.2.7</h1>\n" + b.String() + "</div></body></html>\n")
}

// serverStatus is Apache's mod_status page. Its request list leads to more bait.
func serverStatus(r Request) Response {
	var rows strings.Builder
	for i, uri := range []string{"/backup/latest.zip", "/", "/backup/", "/.env", "/", "/server-status"} {
		fmt.Fprintf(&rows, "<tr><td>%d-0</td><td>%d</td><td>W</td><td>%s</td><td>app-01.internal:80</td><td>GET %s HTTP/1.1</td></tr>\n", i, 2101+i, r.World.ip(50+i), uri)
	}
	return page("<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for app-01.internal</h1>\n<dl><dt>Server Version: Apache/2.4.57 (Unix)</dt><dt>Server uptime: 41 days 3 hours</dt><dt>6 requests currently being processed, 44 idle workers</dt></dl>\n<table border=\"0\"><tr><th>Srv</th><th>PID</th><th>M</th><th>Client</th><th>VHost</th><th>Request</th></tr>\n" + rows.String() + "</table></body></html>\n")
}

// blobFile is a download that never ends.
func blobFile(name, contentType, key string) Response {
	return Response{Status: 200, Blob: NewBlob(name, key), Header: http.Header{"Content-Type": {contentType}, "Accept-Ranges": {"bytes"}}}
}

func subversion(r Request) Response {
	switch r.Path {
	case "/.svn/wc.db":
		return blobFile("wc.db", "application/octet-stream", r.World.AppKey)
	case "/.svn/entries", "/.svn/format":
		out := text("12\n")
		out.Exact = true
		return out
	}
	return NotFound()
}

func mercurial(r Request) Response {
	switch r.Path {
	case "/.hg/requires", "/.hg/store/requires":
		out := text("dotencode\nfncache\ngeneraldelta\nrevlogv1\nstore\n")
		out.Exact = true
		return out
	case "/.hg/hgrc":
		return text(fmt.Sprintf("[paths]\ndefault = https://deploy:%s@hg.internal/platform/app\n", r.World.APIToken))
	}
	return NotFound()
}

// gitIndex is a valid version 2 index. The files it lists are other bait.
func gitIndex() []byte {
	files := []string{".env", "backup/latest.zip", "docker-compose.yml", "wp-config.php"} // sorted, as git requires
	b := []byte("DIRC")
	b = binary.BigEndian.AppendUint32(b, 2)
	b = binary.BigEndian.AppendUint32(b, uint32(len(files)))
	for _, name := range files {
		start := len(b)
		b = append(b, make([]byte, 24)...) // times, device and inode
		b = binary.BigEndian.AppendUint32(b, 0o100644)
		b = append(b, make([]byte, 12)...) // owner and size
		id := sha1.Sum([]byte(name))
		b = append(b, id[:]...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
		b = append(b, name...)
		b = append(b, bytes.Repeat([]byte{0}, 8-(len(b)-start)%8)...)
	}
	sum := sha1.Sum(b)
	return append(b, sum[:]...)
}

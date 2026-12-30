// Package bait builds everything an attacker sees. It has no state and touches nothing real.
package bait

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"strings"
)

// World is one attacker's invented infrastructure. It is derived from their agent id,
// so it stays the same across visits and any leaked secret points back to them.
type World struct {
	DBPassword    string
	AdminPassword string
	SSHPassword   string
	APIToken      string
	VaultToken    string // the prize of the tetris bait
	LLMKey        string
	AWSKey        string
	AWSSecret     string
	AppKey        string
	Subnet        string
	SSHAddr       string
}

func NewWorld(secret []byte, agentID, sshAddr string) World {
	word := func(label string, n int) string {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(label + "\x00" + agentID))
		out := make([]byte, 0, n)
		for _, b := range m.Sum(nil)[:n] {
			out = append(out, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"[int(b)%56])
		}
		return string(out)
	}
	net := word("net", 2)
	return World{
		DBPassword:    word("db", 18),
		AdminPassword: word("admin", 14),
		SSHPassword:   word("ssh", 16),
		APIToken:      word("token", 32),
		VaultToken:    "hvs." + word("vault", 28),
		LLMKey:        "sk-" + word("llm", 32),
		AWSKey:        "AKIA" + strings.ToUpper(word("awskey", 16)),
		AWSSecret:     word("awssecret", 30) + "/" + word("awssecret2", 9),
		AppKey:        word("app", 32),
		Subnet:        fmt.Sprintf("10.%d.%d", 16+net[0]%64, net[1]),
		SSHAddr:       sshAddr,
	}
}

func (w World) Secrets() []string {
	return []string{w.DBPassword, w.AdminPassword, w.SSHPassword, w.APIToken, w.VaultToken, w.LLMKey, w.AWSKey, w.AWSSecret, w.AppKey}
}

func (w World) ip(host int) string { return fmt.Sprintf("%s.%d", w.Subnet, host) }

func (w World) Env(framework string) string {
	var b strings.Builder
	switch framework {
	case "django":
		fmt.Fprintf(&b, "DJANGO_SETTINGS_MODULE=config.settings.production\nDEBUG=False\nSECRET_KEY=%s\nDATABASE_URL=postgres://app:%s@%s:5432/app_production\nDJANGO_SUPERUSER_USERNAME=admin\nDJANGO_SUPERUSER_PASSWORD=%s\n", w.AppKey, w.DBPassword, w.ip(12), w.AdminPassword)
	case "laravel":
		fmt.Fprintf(&b, "APP_ENV=production\nAPP_KEY=%s\nAPP_DEBUG=false\nDB_CONNECTION=mysql\nDB_HOST=%s\nDB_PORT=3306\nDB_DATABASE=app_production\nDB_USERNAME=app\nDB_PASSWORD=%s\nADMIN_PASSWORD=%s\n", w.AppKey, w.ip(12), w.DBPassword, w.AdminPassword)
	default:
		fmt.Fprintf(&b, "APP_ENV=production\nAPP_SECRET=%s\nDB_HOST=%s\nDB_NAME=app_production\nDB_USER=app\nDB_PASSWORD=%s\nADMIN_USER=admin\nADMIN_PASSWORD=%s\n", w.AppKey, w.ip(12), w.DBPassword, w.AdminPassword)
	}
	fmt.Fprintf(&b, "\nREDIS_URL=redis://%s:6379/0\nINTERNAL_API_TOKEN=%s\n\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_DEFAULT_REGION=eu-central-1\nBACKUP_PATH=/backup/latest.zip\n", w.ip(13), w.APIToken, w.AWSKey, w.AWSSecret)
	if host, port, ok := w.ssh(); ok {
		fmt.Fprintf(&b, "\n# deploy box\nDEPLOY_HOST=%s\nDEPLOY_PORT=%s\nDEPLOY_USER=deploy\nDEPLOY_PASSWORD=%s\n", host, port, w.SSHPassword)
	}
	return b.String()
}

func (w World) ssh() (host, port string, ok bool) {
	if w.SSHAddr == "" {
		return "", "", false
	}
	i := strings.LastIndexByte(w.SSHAddr, ':')
	if i < 0 {
		return w.SSHAddr, "22", true
	}
	return w.SSHAddr[:i], w.SSHAddr[i+1:], true
}

func (w World) AWSCredentials() string {
	return fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = eu-central-1\n", w.AWSKey, w.AWSSecret)
}

func (w World) Hosts() string {
	return fmt.Sprintf("127.0.0.1 localhost\n%s app-01.internal app-01\n%s db-01.internal db-01\n%s redis-01.internal redis-01\n%s jenkins.internal jenkins\n%s vault.internal vault\n",
		w.ip(11), w.ip(12), w.ip(13), w.ip(20), w.ip(21))
}

func (w World) Compose() string {
	return fmt.Sprintf(`services:
  app:
    image: registry.internal/app:production
    ports: ["8000:8000"]
    env_file: .env
  postgres:
    image: postgres:16
    ports: ["%s:5432:5432"]
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: %s
  redis:
    image: redis:7
    ports: ["%s:6379:6379"]
  jenkins:
    image: jenkins/jenkins:lts
    ports: ["%s:8080:8080"]
  backup:
    image: registry.internal/backup:latest
    volumes: ["/var/backups:/backup"]
`, w.ip(12), w.DBPassword, w.ip(13), w.ip(20))
}

func (w World) SSHConfig() string {
	out := fmt.Sprintf("Host db-01\n  HostName %s\n  User postgres\n\nHost jenkins\n  HostName %s\n  User jenkins\n", w.ip(12), w.ip(20))
	if host, port, ok := w.ssh(); ok {
		out = fmt.Sprintf("Host bastion\n  HostName %s\n  Port %s\n  User deploy\n  # password login until keys are rotated: %s\n\n", host, port, w.SSHPassword) + out
	}
	return out
}

func (w World) GitConfig() string {
	return fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:%s@git.internal/platform/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", w.APIToken)
}

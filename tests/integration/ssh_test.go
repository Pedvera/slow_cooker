package integration

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/sshd"
)

func startSSH(t *testing.T, sessions int64) (string, *agents.Tracker) {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "key")
	key, err := sshd.LoadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	again, err := sshd.LoadKey(keyFile)
	if err != nil || ssh.FingerprintSHA256(again.PublicKey()) != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatalf("host key changes on restart: %v", err)
	}
	set, err := rules.Compile(nil, nil, rules.Allow{})
	if err != nil {
		t.Fatal(err)
	}
	tr := tracker(t, agents.Memory{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	s := &sshd.Server{Tracker: tr, Rules: set, World: world, Key: key, Sticky: time.Minute, MaxHold: time.Minute, Delay: time.Millisecond, AcceptAfter: 2, MaxSessions: sessions}
	go func() { done <- s.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		tr.Close()
	})
	return l.Addr().String(), tr
}

func dial(addr, password string) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
}

func TestSSH(t *testing.T) {
	t.Parallel()
	addr, tr := startSSH(t, 10)
	for range 2 {
		if c, err := dial(addr, "guess"); err == nil {
			c.Close()
			t.Fatal("the first guesses must fail")
		}
	}
	c, err := dial(addr, "guess")
	if err != nil {
		t.Fatalf("the third guess must work: %v", err)
	}
	defer c.Close()
	run := func(line string) (string, error) {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		out, err := s.CombinedOutput(line)
		return string(out), err
	}
	if out, err := run("rm /var/log/app/debug.log; df -h"); err != nil || !strings.Contains(out, "100%") {
		t.Errorf("df: %q %v", out, err)
	}
	if out, _ := run("ls /var/log/app"); out != "debug.log.1\n" {
		t.Errorf("deleted file is back: %q", out)
	}
	_, err = run("nosuch")
	if e, ok := err.(*ssh.ExitError); !ok || e.ExitStatus() != 127 {
		t.Errorf("exit status: %v", err)
	}
	if conn, err := c.Dial("tcp", "127.0.0.1:80"); err == nil {
		conn.Close()
		t.Error("port forwarding works")
	}
	if l, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Error("reverse forwarding works")
	}
	kinds := map[string]int{}
	for _, e := range tr.Events("") {
		kinds[e.Kind]++
	}
	if kinds[agents.SSHLogin] != 1 || kinds[agents.SSHCommand] != 3 {
		t.Errorf("events: %v", kinds)
	}
}

func TestSSHTerminal(t *testing.T) {
	t.Parallel()
	addr, tr := startSSH(t, 10)
	web := tr.Trap("6.6.6.6", "bot", time.Minute, "env", "GET /.env").ID
	c, err := dial(addr, world(web).SSHPassword)
	if err != nil {
		t.Fatalf("a leaked password must work at once: %v", err)
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	s.Stdout, s.Stdin = &out, strings.NewReader("cd /etc\rpwd\rexit\r")
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "deploy@app-01:/etc$ ") || !strings.Contains(out.String(), "\r\n/etc\r\n") {
		t.Errorf("terminal shows %q", out.String())
	}
	linked := false
	for _, a := range tr.Agents() {
		linked = linked || len(a.LinkedTo) == 1 && a.LinkedTo[0] == web
	}
	if !linked {
		t.Error("the SSH client is not linked to the web client that stole the password")
	}
}

func TestSSHLimit(t *testing.T) {
	t.Parallel()
	addr, _ := startSSH(t, 1)
	held, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := held.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(addr, "x"); err == nil {
		c.Close()
		t.Error("accepted more sessions than allowed")
	}
}

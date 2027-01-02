// Package sshd is a fake SSH server. It has no access to the host.
package sshd

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/msoedov/slow_cooker/internal/agents"
	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/metrics"
	"github.com/msoedov/slow_cooker/internal/rules"
	"github.com/msoedov/slow_cooker/internal/tarpit"
)

const (
	handshakeWait = 60 * time.Second
	maxMachines   = 1000
	maxLine       = 16 << 10
)

type Server struct {
	Tracker     *agents.Tracker
	Rules       *rules.Set
	World       func(agentID string) bait.World
	Key         ssh.Signer
	Sticky      time.Duration
	MaxHold     time.Duration
	Delay       time.Duration
	AcceptAfter int
	MaxSessions int64

	active   atomic.Int64
	mu       sync.Mutex
	machines map[string]*Machine
}

func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	defer context.AfterFunc(ctx, func() { l.Close() })()
	var lastFull time.Time
	for {
		conn, err := l.Accept()
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			// Usually out of file descriptors: wait for some to be freed.
			slog.Warn("ssh accept failed", "err", err)
			tarpit.Sleep(ctx, time.Second)
			continue
		}
		if s.active.Add(1) > s.MaxSessions {
			s.active.Add(-1)
			metrics.Add("ssh_rejected", 1)
			if time.Since(lastFull) > time.Minute {
				lastFull = time.Now()
				slog.Warn("ssh is full, dropping connections", "sessions", s.MaxSessions, "ip", host(conn))
			}
			conn.Close()
			continue
		}
		metrics.Add("ssh_sessions", 1)
		metrics.Add("ssh_active", 1)
		go func() {
			defer metrics.Add("ssh_active", -1)
			defer s.active.Add(-1)
			defer conn.Close()
			s.handle(ctx, conn)
		}()
	}
}

func host(c net.Conn) string {
	h, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return h
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	addr, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	ip := addr.Addr().Unmap()
	if s.Rules.Allowed(ip, "") {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, s.MaxHold)
	defer cancel()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	conn.SetDeadline(time.Now().Add(handshakeWait))

	start, agentID := time.Now(), ""
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7",
		MaxAuthTries:  6,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			agentID = s.Tracker.Trap(ip.String(), string(meta.ClientVersion()), s.Sticky, "ssh", "user="+meta.User()).ID
			a := s.Tracker.Hit(agentID)
			known := s.Tracker.CheckCanary(agentID, string(password))
			if known || a.LoggedIn {
				s.Tracker.Update(agentID, func(a *agents.Agent) { a.LoggedIn = true })
				return nil, nil
			}
			a = s.Tracker.Update(agentID, func(a *agents.Agent) {
				a.LoginFails++
				a.LoggedIn = a.LoginFails > s.AcceptAfter
			})
			if a.LoggedIn {
				return nil, nil
			}
			slog.Info("ssh password refused", "agent", agentID, "ip", ip.String(), "user", meta.User(), "fails", a.LoginFails)
			tarpit.Sleep(ctx, 2*s.Delay)
			return nil, errors.New("wrong password")
		},
	}
	config.AddHostKey(s.Key)
	sshConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if agentID != "" {
		defer func() { s.Tracker.Waste(agentID, time.Since(start)) }()
	}
	if err != nil {
		if agentID == "" { // port scans and key-only clients never try a password
			slog.Info("ssh left without a password", "ip", ip.String(), "err", err)
		}
		return
	}
	defer sshConn.Close()
	conn.SetDeadline(time.Time{})
	client := string(sshConn.ClientVersion())
	s.Tracker.Record(agents.Event{Kind: agents.SSHLogin, Agent: agentID, IP: ip.String(), Client: client, Detail: "user=" + sshConn.User()})
	defer func() {
		slog.Info("ssh session ended", "agent", agentID, "ip", ip.String(), "held", time.Since(start).Round(time.Millisecond))
	}()
	// Global requests ask for port forwarding. All are refused, so nobody can use us as a proxy.
	go ssh.DiscardRequests(requests)

	sess := &session{
		shell: NewShell(s.machine(agentID), s.Delay),
		log: func(line string) {
			s.Tracker.Record(agents.Event{Kind: agents.SSHCommand, Agent: agentID, IP: ip.String(), Client: client, Detail: line})
		},
	}
	for next := range channels {
		if next.ChannelType() != "session" {
			next.Reject(ssh.Prohibited, "administratively prohibited")
			continue
		}
		channel, reqs, err := next.Accept()
		if err != nil {
			return
		}
		// One channel at a time: more would let a single login multiply our work.
		sess.serve(ctx, channel, reqs)
	}
}

func (s *Server) machine(id string) *Machine {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.machines[id]; m != nil {
		return m
	}
	if s.machines == nil || len(s.machines) >= maxMachines {
		s.machines = map[string]*Machine{}
	}
	m := NewMachine(s.World(id))
	s.machines[id] = m
	return m
}

type session struct {
	shell *Shell
	log   func(string)
}

func (s *session) serve(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pty := false
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			pty = true
			req.Reply(true, nil)
		case "env", "window-change":
			req.Reply(true, nil)
		case "exec":
			var payload struct{ Command string }
			if ssh.Unmarshal(req.Payload, &payload) != nil || len(payload.Command) > maxLine {
				req.Reply(false, nil)
				return
			}
			req.Reply(true, nil)
			go drain(reqs, cancel)
			exit(ch, s.run(ctx, ch, payload.Command))
			return
		case "shell":
			req.Reply(true, nil)
			go drain(reqs, cancel)
			s.interactive(ctx, ch, pty)
			exit(ch, 0)
			return
		default:
			req.Reply(false, nil)
		}
	}
}

// drain answers late requests and cancels the running command when the client leaves.
func drain(reqs <-chan *ssh.Request, cancel context.CancelFunc) {
	ssh.DiscardRequests(reqs)
	cancel()
}

func exit(ch ssh.Channel, code int) {
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
}

func (s *session) run(ctx context.Context, w io.Writer, line string) int {
	if strings.TrimSpace(line) == "" {
		return 0
	}
	s.log(line)
	out, code := s.shell.Run(ctx, line)
	for len(out) > 0 {
		n, pause := min(512, len(out)), s.shell.delay/4
		if i := strings.IndexByte(out[:n], '\f'); i >= 0 {
			n, pause = i+1, s.shell.delay
		}
		if _, err := io.WriteString(w, strings.TrimSuffix(out[:n], "\f")); err != nil {
			return code
		}
		out = out[n:]
		if tarpit.Sleep(ctx, pause) != nil {
			return code
		}
	}
	return code
}

func (s *session) interactive(ctx context.Context, ch ssh.Channel, pty bool) {
	if !pty {
		lines := bufio.NewScanner(ch)
		lines.Buffer(nil, maxLine)
		for lines.Scan() && ctx.Err() == nil && !s.shell.Done() {
			s.run(ctx, ch, lines.Text())
		}
		return
	}
	t := term.NewTerminal(ch, s.shell.Prompt())
	fmt.Fprint(t, "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n\n  Usage of /:   100.0% of 38.70GB\n  => / is using 100.0% of 38.70GB\n\n")
	for ctx.Err() == nil && !s.shell.Done() {
		line, err := t.ReadLine()
		if err != nil {
			return
		}
		s.run(ctx, t, line)
		t.SetPrompt(s.shell.Prompt())
	}
}

// LoadKey reads the host key, or creates one on the first start.
func LoadKey(file string) (ssh.Signer, error) {
	data, err := os.ReadFile(file)
	if err == nil {
		return ssh.ParsePrivateKey(data)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

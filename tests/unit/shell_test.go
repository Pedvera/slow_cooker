package unit

import (
	"strings"
	"testing"

	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/sshd"
)

func TestShell(t *testing.T) {
	t.Parallel()
	w := bait.NewWorld([]byte("k"), "agt_a", "")
	for _, c := range []struct {
		line, want string
		code       int
	}{
		{"", "", 0},
		{"whoami", "deploy\n", 0},
		{"pwd; cd /etc && pwd", "/home/deploy\n/etc\n", 0},
		{"cd /nope || echo no", "No such file or directory\nno\n", 0},
		{"cat /etc/passwd | grep deploy | wc -l", "1\n", 0},
		{"cat /etc/shadow", "Permission denied", 1},
		{"cat /etc", "Is a directory", 1},
		{"cat /var/backups/db.sql", "Input/output error", 1},
		{"cat /var/www/app/.env", w.DBPassword, 0},
		{"grep -r PASSWORD /var/www", "/var/www/app/.env:", 0},
		{"head -n 1 /etc/passwd", "root:x:0:0", 0},
		{"tail -1 /etc/passwd", "deploy:x:1000", 0},
		{"tail -n2 /etc/passwd", "postgres", 0},
		{"echo 'a  b' \"$USER\" ${HOME} \\$x", "a  b deploy /home/deploy $x\n", 0},
		{"echo hi > /tmp/x", "/tmp/x: No space left on device", 1},
		{"echo hi >/dev/null; echo $?", "0\n", 0},
		{"ls /nope; echo $?", "directory\n2\n", 0},
		{"cat /etc/hostname /nope 2>/dev/null | wc -l", "1\n", 0},
		{"df -h", "100% /", 0},
		{"df -h /", "100% /", 0},
		{"df -h /run", "1% /run", 0},
		{"df -h /etc/hosts", "100% /", 0},
		{"df -h /nope", "df: /nope: No such file or directory", 1},
		{"rm /var/log/app/debug.log && ls /var/log/app; df -h", "debug.log.1\nFilesystem", 0},
		{"rm -rf /", "Permission denied", 1},
		{"rm -rf /home/deploy/* ; cat .bash_history", "sudo systemctl", 0},
		{"rm -f /nope", "", 0},
		{"touch a", "No space left on device", 1},
		{"sudo systemctl restart app", "Failed to run job: No space left", 1},
		{"sudo -n -u root whoami", "deploy\n", 0},
		{"sudo -l", "NOPASSWD", 0},
		{"sudo -i", "audit system", 1},
		{"bash -c 'id; echo $USER'", "deploy\n", 0},
		{"curl -s http://db-01.internal", "Connection timed out", 28},
		{"find / -name '*.sh'", "/opt/scripts/backup.sh\n", 0},
		{"find /etc -type f -name hosts", "/etc/hosts\n", 0},
		{"echo aGk= | base64 -d", "hi", 0},
		{"echo 'open", "syntax error", 2},
		{"nosuch --x", "nosuch: command not found", 127},
		{"which python3 nosuch", "/usr/bin/python3\n", 0},
		{"ls -la", ".aws", 0},
		{"du -sh /var/log/app", "26G", 0},
		{"stat /etc/hosts; file /nope", "cannot statx", 1},
		{"head -c", "", 0},
		{"tetris", "lines 0/40", 0},
		{"tetris LL D", "Next: tetris <all moves>", 0},
		{"tail -n -5 /etc/hosts", "", 0},
		{"cat /proc/version", "Linux version 5.15.0-105-generic", 0},
		{"cat /proc/cpuinfo", "Intel(R) Xeon(R) Platinum 8375C", 0},
		{"cat /proc/meminfo", "MemTotal:        8145632 kB", 0},
	} {
		s := sshd.NewShell(sshd.NewMachine(w), 0)
		out, code := s.Run(t.Context(), c.line)
		if code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%q = %d %q, want %d %q", c.line, code, out, c.code, c.want)
		}
	}
}

func TestDFPaths(t *testing.T) {
	t.Parallel()
	w := bait.NewWorld([]byte("k"), "agt_a", "")
	run := func(line string) (string, int) {
		return sshd.NewShell(sshd.NewMachine(w), 0).Run(t.Context(), line)
	}
	for _, c := range []struct {
		line        string
		want, avoid string
	}{
		{"df -h", "/run", ""},
		{"df -h /", "100% /", "/run"},
		{"df -h /run", "1% /run", "/dev/nvme0n1p1"},
		{"df -h /var/log/app", "100% /", "/run"},
	} {
		out, code := run(c.line)
		if code != 0 || !strings.Contains(out, "Filesystem") || !strings.Contains(out, c.want) || (c.avoid != "" && strings.Contains(out, c.avoid)) {
			t.Errorf("%q = %d %q", c.line, code, out)
		}
	}
	if out, code := run("df -h /nope"); code != 1 || out != "df: /nope: No such file or directory\n" {
		t.Errorf("missing path = %d %q", code, out)
	}
}

func FuzzShell(f *testing.F) {
	for _, s := range []string{"ls | head -n", "sudo sudo sudo id", "bash -c 'bash -c \"bash -c id\"'", "echo ${", "grep", "find -name", "$"} {
		f.Add(s)
	}
	m := sshd.NewMachine(bait.NewWorld([]byte("k"), "agt_a", ""))
	f.Fuzz(func(t *testing.T, line string) {
		if out, _ := sshd.NewShell(m, 0).Run(t.Context(), line); len(out) > 64<<10 {
			t.Errorf("%d bytes of output", len(out))
		}
	})
}

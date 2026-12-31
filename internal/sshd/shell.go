package sshd

import (
	"context"
	"encoding/base64"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/msoedov/slow_cooker/internal/bait"
	"github.com/msoedov/slow_cooker/internal/tarpit"
	"github.com/msoedov/slow_cooker/internal/tetris"
)

const (
	noSpace   = "No space left on device"
	maxOutput = 64 << 10
	lastCode  = "\x00" // stands for $? until the command before it has finished
)

// Machine is one attacker's fake server. It outlives connections, so files they
// delete stay deleted when they come back.
type Machine struct {
	mu    sync.Mutex
	files files
	world bait.World
	boot  time.Time
}

func NewMachine(w bait.World) *Machine {
	now := time.Now()
	return &Machine{files: newFiles(w, now), world: w, boot: now.Add(-41 * 24 * time.Hour)}
}

// Shell runs fake commands. It never starts a process, opens a socket or reads the real disk.
type Shell struct {
	m     *Machine
	user  string
	cwd   string
	last  int
	depth int
	quit  bool
	delay time.Duration
}

func NewShell(m *Machine, delay time.Duration) *Shell {
	return &Shell{m: m, user: "deploy", cwd: "/home/deploy", delay: delay}
}

func (s *Shell) Prompt() string {
	return "deploy@app-01:" + strings.Replace(s.cwd, "/home/deploy", "~", 1) + "$ "
}

func (s *Shell) Done() bool { return s.quit }

func (s *Shell) env(name string) string {
	return map[string]string{
		"HOME": "/home/deploy", "USER": s.user, "PWD": s.cwd, "SHELL": "/bin/bash", "?": lastCode,
		"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOSTNAME": "app-01",
	}[name]
}

// Run executes a line and returns what the terminal shows and the exit code.
func (s *Shell) Run(ctx context.Context, line string) (string, int) {
	commands, err := parse(line, s.env)
	if err != nil {
		s.last = 2
		return err.Error() + "\n", 2
	}
	var out strings.Builder
	piped := ""
	for i, c := range commands {
		if c.joined == "&&" && s.last != 0 || c.joined == "||" && s.last == 0 {
			continue
		}
		stdin := ""
		if c.joined == "|" {
			stdin = piped
		}
		var text string
		if tarpit.Sleep(ctx, s.delay) != nil {
			break
		}
		for j := range c.args {
			c.args[j] = strings.ReplaceAll(c.args[j], lastCode, strconv.Itoa(s.last))
		}
		text, s.last = s.exec(ctx, c.args, stdin)
		if c.quiet && len(c.args) > 0 {
			text = dropErrors(text, path.Base(c.args[0]))
		}
		if c.write != "" {
			text, s.last = s.redirect(c.write)
		}
		if i+1 < len(commands) && commands[i+1].joined == "|" {
			piped = text
			continue
		}
		out.WriteString(text)
		if s.quit || out.Len() > maxOutput {
			break
		}
	}
	text := out.String()
	return text[:min(len(text), maxOutput)], s.last
}

// dropErrors removes the lines that a real tool prints to stderr.
func dropErrors(text, tool string) string {
	var out strings.Builder
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, tool+": ") && !strings.HasPrefix(line, "bash: ") {
			out.WriteString(line)
		}
	}
	return out.String()
}

func (s *Shell) redirect(target string) (string, int) {
	if target == "/dev/null" {
		return "", 0
	}
	return "bash: " + target + ": " + noSpace + "\n", 1
}

func (s *Shell) abs(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = "/home/deploy" + p[1:]
	}
	if !path.IsAbs(p) {
		p = s.cwd + "/" + p
	}
	return path.Clean(p)
}

func (s *Shell) exec(ctx context.Context, args []string, stdin string) (string, int) {
	if len(args) == 0 {
		return "", 0
	}
	name := path.Base(args[0])
	flags, rest := split(args[1:])
	if hang, ok := unreachable[name]; ok {
		if tarpit.Sleep(ctx, 10*s.delay) != nil {
			return "", 130
		}
		target := "db-01.internal"
		if len(rest) > 0 {
			target = rest[len(rest)-1]
		}
		return fmt.Sprintf(hang.text, target), hang.code
	}
	s.m.mu.Lock()
	run, ok := builtins[name]
	if ok {
		defer s.m.mu.Unlock()
		return run(s, flags, rest, stdin)
	}
	s.m.mu.Unlock()
	switch name {
	case "sudo":
		own, inner := sudoFlags(args[1:])
		if own == "l" {
			return "User deploy may run the following commands on app-01:\n    (root) NOPASSWD: /usr/bin/systemctl restart app, /usr/bin/journalctl\n", 0
		}
		if len(inner) == 0 {
			return "sudo: unable to open audit system: " + noSpace + "\n", 1
		}
		text, code := s.nested(func() (string, int) { return s.exec(ctx, inner, stdin) })
		return "sudo: unable to write /var/log/sudo.log: " + noSpace + "\n" + text, code
	case "bash", "sh":
		if len(rest) == 0 {
			return "", 0
		}
		if !strings.Contains(flags, "c") {
			return "bash: cannot create temp file for here-document: " + noSpace + "\n", 1
		}
		return s.nested(func() (string, int) { return s.Run(ctx, rest[0]) })
	}
	return "bash: " + args[0] + ": command not found\n", 127
}

func (s *Shell) nested(run func() (string, int)) (string, int) {
	if s.depth > 3 {
		return "bash: fork: retry: Resource temporarily unavailable\n", 254
	}
	s.depth++
	defer func() { s.depth-- }()
	return run()
}

// sudoFlags separates sudo's own flags from the command it should run.
func sudoFlags(args []string) (flags string, inner []string) {
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			return flags, args[i:]
		}
		flags += strings.TrimLeft(args[i], "-")
		if args[i] == "-u" || args[i] == "-g" {
			i++
		}
	}
	return flags, nil
}

func split(args []string) (flags string, rest []string) {
	for i, a := range args {
		if a == "--" {
			return flags, append(rest, args[i+1:]...)
		}
		if len(a) > 1 && a[0] == '-' {
			flags += strings.TrimLeft(a, "-")
			continue
		}
		rest = append(rest, a)
	}
	return flags, rest
}

type failure struct {
	text string
	code int
}

// unreachable tools take a long time and then fail. %s is the last argument.
var unreachable = map[string]failure{
	"ssh":       {"ssh: connect to host %s port 22: Connection timed out\n", 255},
	"scp":       {"scp: %s: " + noSpace + "\n", 1},
	"rsync":     {"rsync: write failed on \"%s\": " + noSpace + " (28)\n", 11},
	"curl":      {"curl: (28) Failed to connect to %s: Connection timed out\n", 28},
	"wget":      {"Resolving %s... connected.\nHTTP request sent, awaiting response... Read error (Connection timed out). Retrying.\n", 4},
	"nc":        {"nc: connect to %s: Connection timed out\n", 1},
	"psql":      {"psql: error: connection to server failed: FATAL: remaining connection slots are reserved (%s)\n", 2},
	"mysql":     {"ERROR 1040 (HY000): Too many connections (%s)\n", 1},
	"redis-cli": {"(error) MISCONF Redis is configured to save RDB snapshots, but it is unable to persist on disk (%s)\n", 1},
	"aws":       {"Connect timeout on endpoint URL for: \"%s\"\n", 255},
	"apt":       {"E: You don't have enough free space in /var/cache/apt/archives/. (%s)\n", 100},
	"apt-get":   {"E: You don't have enough free space in /var/cache/apt/archives/. (%s)\n", 100},
	"pip":       {"ERROR: Could not install packages due to an OSError: [Errno 28] " + noSpace + ": '%s'\n", 1},
	"docker":    {"Error response from daemon: write /var/lib/docker/tmp: " + noSpace + " (%s)\n", 1},
	"unzip":     {"%s:  write error (disk full?).  Continue? (y/n/^C) \n", 50},
	"tar":       {"tar: %s: Cannot write: " + noSpace + "\ntar: Exiting with failure status due to previous errors\n", 2},
	"zip":       {"zip I/O error: " + noSpace + "\nzip error: Output file write failure (%s)\n", 14},
	"python3":   {"OSError: [Errno 28] " + noSpace + ": '%s'\n", 1},
	"nmap":      {"Starting Nmap 7.80\nNmap scan report for %s\nHost is up (0.41s latency).\nPORT     STATE    SERVICE\n22/tcp   open     ssh\n5432/tcp open     postgresql\n6379/tcp open     redis\n8080/tcp filtered http-proxy\n", 0},
}

type builtin func(s *Shell, flags string, args []string, stdin string) (string, int)

func say(text string) builtin {
	return func(*Shell, string, []string, string) (string, int) { return text, 0 }
}

func full(name string) builtin {
	return func(_ *Shell, _ string, args []string, _ string) (string, int) {
		if len(args) == 0 {
			return name + ": missing operand\n", 1
		}
		return fmt.Sprintf("%s: cannot create '%s': %s\n", name, args[len(args)-1], noSpace), 1
	}
}

var builtins map[string]builtin

func init() {
	builtins = map[string]builtin{
		"ls": ls, "cat": cat, "cd": cd, "rm": rm, "df": df, "du": du, "find": find, "grep": grep, "ps": ps, "ss": ports, "netstat": ports,
		"head": head, "tail": tail, "wc": wc, "systemctl": systemctl, "kill": kill, "base64": encode64, "stat": stat, "file": stat,
		"mkdir": full("mkdir"), "touch": full("touch"), "cp": full("cp"), "mv": full("mv"), "tee": full("tee"), "ln": full("ln"), "mktemp": say("mktemp: failed to create file via template '/tmp/tmp.XXXXXXXXXX': " + noSpace + "\n"),
		"true": say(""), "clear": say(""), "sync": say(""), "export": say(""), "set": say(""), "chmod": say(""), "history": history,
		"whoami":   func(s *Shell, _ string, _ []string, _ string) (string, int) { return s.user + "\n", 0 },
		"pwd":      func(s *Shell, _ string, _ []string, _ string) (string, int) { return s.cwd + "\n", 0 },
		"id":       say("uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),27(sudo),999(docker)\n"),
		"hostname": say("app-01\n"),
		"lsof":     say("COMMAND  PID   USER   FD   TYPE DEVICE    SIZE/OFF NLINK  NODE NAME\npython3 1183 deploy    3w   REG  259,1 18253611008     0 39127 /var/log/app/debug.log (deleted)\npython3 1183 deploy    4w   REG  259,1  9663676416     0 39131 /var/log/app/debug.log.1 (deleted)\n"),
		"uname": func(_ *Shell, flags string, _ []string, _ string) (string, int) {
			if flags == "" {
				return "Linux\n", 0
			}
			if flags == "r" {
				return "5.15.0-105-generic\n", 0
			}
			return "Linux app-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n", 0
		},
		"date": func(*Shell, string, []string, string) (string, int) {
			return time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n", 0
		},
		"uptime": func(s *Shell, _ string, _ []string, _ string) (string, int) {
			return fmt.Sprintf(" %s up %d days,  3:12,  1 user,  load average: 7.91, 8.02, 7.88\n", time.Now().UTC().Format("15:04:05"), int(time.Since(s.m.boot).Hours()/24)), 0
		},
		"free": say("               total        used        free      shared  buff/cache   available\nMem:         8145632     7702120      121004       18220      322508      198112\nSwap:              0           0           0\n"),
		"env": func(s *Shell, _ string, _ []string, _ string) (string, int) {
			return "SHELL=/bin/bash\nPWD=" + s.cwd + "\nLOGNAME=deploy\nHOME=/home/deploy\nUSER=deploy\n" + s.m.world.Env("django"), 0
		},
		"ip":       func(s *Shell, _ string, _ []string, _ string) (string, int) { return addresses(s), 0 },
		"ifconfig": func(s *Shell, _ string, _ []string, _ string) (string, int) { return addresses(s), 0 },
		"crontab":  say("*/5 * * * * /opt/scripts/sync.sh\n"),
		"echo": func(_ *Shell, flags string, args []string, _ string) (string, int) {
			if flags == "n" {
				return strings.Join(args, " "), 0
			}
			return strings.Join(args, " ") + "\n", 0
		},
		// Session.run pauses at each form feed, so the frames play like a video.
		"tetris": func(s *Shell, _ string, args []string, _ string) (string, int) {
			return strings.Join(tetris.Play(s.m.world.AppKey, strings.Join(args, ""), "Next: tetris <all moves>\n", s.m.world.VaultToken), "\f"), 0
		},
		"which": func(_ *Shell, _ string, args []string, _ string) (string, int) {
			var out strings.Builder
			for _, a := range args {
				_, slow := unreachable[a]
				if builtins[a] != nil || slow {
					out.WriteString("/usr/bin/" + a + "\n")
				}
			}
			if out.Len() == 0 {
				return "", 1
			}
			return out.String(), 0
		},
	}
	for _, name := range []string{"exit", "logout"} {
		builtins[name] = func(s *Shell, _ string, _ []string, _ string) (string, int) {
			s.quit = true
			return "", 0
		}
	}
	builtins["journalctl"] = say(strings.Repeat("app-01 python3[1183]: OSError: [Errno 28] No space left on device\n", 30))
	builtins["printenv"] = builtins["env"]
}

func addresses(s *Shell) string {
	return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet " + s.m.world.Subnet + ".11/24 brd " + s.m.world.Subnet + ".255 scope global eth0\n"
}

func history(s *Shell, _ string, _ []string, _ string) (string, int) {
	var out strings.Builder
	for i, line := range strings.Split(strings.TrimSpace(s.m.files["/home/deploy/.bash_history"].data), "\n") {
		fmt.Fprintf(&out, "%5d  %s\n", i+1, line)
	}
	return out.String(), 0
}

func ls(s *Shell, flags string, args []string, _ string) (string, int) {
	if len(args) == 0 {
		args = []string{"."}
	}
	var out strings.Builder
	code := 0
	for _, arg := range args {
		p := s.abs(arg)
		n := s.m.files[p]
		if n == nil {
			fmt.Fprintf(&out, "ls: cannot access '%s': No such file or directory\n", arg)
			code = 2
			continue
		}
		if n.dir && !n.readable(s.user) {
			fmt.Fprintf(&out, "ls: cannot open directory '%s': Permission denied\n", arg)
			code = 2
			continue
		}
		names := []string{arg}
		if n.dir {
			names = s.m.files.children(p)
			if len(args) > 1 {
				out.WriteString(arg + ":\n")
			}
		}
		for _, name := range names {
			if n.dir && name[0] == '.' && !strings.ContainsAny(flags, "aA") {
				continue
			}
			if !strings.Contains(flags, "l") {
				out.WriteString(name + "\n")
				continue
			}
			c := n
			if n.dir {
				c = s.m.files[path.Join(p, name)]
			}
			size := strconv.FormatInt(c.size, 10)
			if strings.Contains(flags, "h") {
				size = human(c.size)
			}
			fmt.Fprintf(&out, "%s 1 %-8s %-8s %11s %s %s\n", c.mode, c.owner, c.owner, size, c.mtime.Format("Jan _2 15:04"), name)
		}
	}
	return out.String(), code
}

func human(n int64) string {
	for _, unit := range []string{"", "K", "M"} {
		if n < 1024 {
			return strconv.FormatInt(n, 10) + unit
		}
		n /= 1024
	}
	return strconv.FormatInt(n, 10) + "G"
}

// read joins the named files, or passes stdin through when there are none.
func (s *Shell) read(tool string, args []string, stdin string) (string, int) {
	if len(args) == 0 {
		return stdin, 0
	}
	var out strings.Builder
	code := 0
	for _, arg := range args {
		n := s.m.files[s.abs(arg)]
		problem := ""
		switch {
		case n == nil:
			problem = "No such file or directory"
		case n.dir:
			problem = "Is a directory"
		case !n.readable(s.user):
			problem = "Permission denied"
		case n.data == "" && n.size > 0:
			problem = "Input/output error"
		}
		if problem != "" {
			fmt.Fprintf(&out, "%s: %s: %s\n", tool, arg, problem)
			code = 1
			continue
		}
		out.WriteString(n.data)
	}
	return out.String(), code
}

func cat(s *Shell, _ string, args []string, stdin string) (string, int) {
	return s.read("cat", args, stdin)
}

func cd(s *Shell, _ string, args []string, _ string) (string, int) {
	target := "~"
	if len(args) > 0 {
		target = args[0]
	}
	p := s.abs(target)
	n := s.m.files[p]
	if n == nil {
		return "bash: cd: " + target + ": No such file or directory\n", 1
	}
	if !n.dir {
		return "bash: cd: " + target + ": Not a directory\n", 1
	}
	if !n.readable(s.user) {
		return "bash: cd: " + target + ": Permission denied\n", 1
	}
	s.cwd = p
	return "", 0
}

// rm works, but df never improves: the app still holds the deleted logs open,
// which is how a real disk behaves in this state.
func rm(s *Shell, flags string, args []string, _ string) (string, int) {
	var out strings.Builder
	code := 0
	for _, arg := range args {
		p := s.abs(arg)
		n := s.m.files[p]
		problem := ""
		switch {
		case n == nil:
			problem = "No such file or directory"
		case n.dir && !strings.ContainsAny(flags, "rR"):
			problem = "Is a directory"
		case n.owner != s.user || p == "/home/deploy":
			problem = "Permission denied"
		}
		if problem != "" {
			if n != nil || !strings.Contains(flags, "f") {
				fmt.Fprintf(&out, "rm: cannot remove '%s': %s\n", arg, problem)
				code = 1
			}
			continue
		}
		for _, child := range s.m.files.under(p) {
			if child != "/home/deploy/.bash_history" {
				delete(s.m.files, child)
			}
		}
	}
	return out.String(), code
}

func df(s *Shell, flags string, args []string, _ string) (string, int) {
	header := "Filesystem     1K-blocks     Used Available Use% Mounted on\n"
	rows := []string{
		"/dev/nvme0n1p1  40581564 40581564         0 100% /\n",
		"tmpfs             814564     1116    813448   1% /run\n",
	}
	if strings.Contains(flags, "h") {
		header = "Filesystem      Size  Used Avail Use% Mounted on\n"
		rows = []string{
			"/dev/nvme0n1p1   39G   39G     0 100% /\n",
			"tmpfs           796M  1.1M  795M   1% /run\n",
		}
	}
	selected := []int{}
	if len(args) == 0 {
		selected = []int{0, 1}
	}
	var errs strings.Builder
	code := 0
	for _, arg := range args {
		p := s.abs(arg)
		switch {
		case p == "/run" || (strings.HasPrefix(p, "/run/") && s.m.files[p] != nil):
			selected = append(selected, 1)
		case !strings.HasPrefix(p, "/run/") && s.m.files[p] != nil:
			selected = append(selected, 0)
		default:
			fmt.Fprintf(&errs, "df: %s: No such file or directory\n", arg)
			code = 1
		}
	}
	var out strings.Builder
	if len(selected) > 0 {
		out.WriteString(header)
		seen := map[int]bool{}
		for _, i := range selected {
			if !seen[i] {
				seen[i] = true
				out.WriteString(rows[i])
			}
		}
	}
	out.WriteString(errs.String())
	return out.String(), code
}

func du(s *Shell, flags string, args []string, _ string) (string, int) {
	if len(args) == 0 {
		args = []string{"."}
	}
	var out strings.Builder
	code := 0
	for _, arg := range args {
		p := s.abs(arg)
		if s.m.files[p] == nil {
			fmt.Fprintf(&out, "du: cannot access '%s': No such file or directory\n", arg)
			code = 1
			continue
		}
		size := strconv.FormatInt(s.m.files.total(p)/1024, 10)
		if strings.Contains(flags, "h") {
			size = human(s.m.files.total(p))
		}
		out.WriteString(size + "\t" + arg + "\n")
	}
	return out.String(), code
}

func find(s *Shell, flags string, args []string, _ string) (string, int) {
	root, pattern := ".", ""
	if len(args) > 0 {
		root = args[0]
	}
	if strings.Contains(flags, "name") && len(args) > 0 {
		pattern = args[len(args)-1]
		if len(args) == 1 {
			root = "."
		}
	}
	p := s.abs(root)
	if s.m.files[p] == nil {
		return "find: '" + root + "': No such file or directory\n", 1
	}
	var out strings.Builder
	for _, f := range s.m.files.under(p) {
		if pattern != "" {
			if ok, err := path.Match(pattern, path.Base(f)); err != nil || !ok {
				continue
			}
		}
		out.WriteString(root + strings.TrimPrefix(f, strings.TrimSuffix(p, "/")) + "\n")
	}
	return out.String(), 0
}

func grep(s *Shell, flags string, args []string, stdin string) (string, int) {
	if len(args) == 0 {
		return "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2
	}
	pattern, targets := args[0], args[1:]
	fold := func(t string) string {
		if strings.Contains(flags, "i") {
			return strings.ToLower(t)
		}
		return t
	}
	var out strings.Builder
	search := func(prefix, text string) {
		for line := range strings.Lines(text) {
			if strings.Contains(fold(line), fold(pattern)) != strings.Contains(flags, "v") {
				out.WriteString(prefix + strings.TrimSuffix(line, "\n") + "\n")
			}
		}
	}
	if len(targets) == 0 {
		search("", stdin)
	}
	for _, t := range targets {
		p := s.abs(t)
		if n := s.m.files[p]; n != nil && n.dir && strings.ContainsAny(flags, "rR") {
			for _, f := range s.m.files.under(p) {
				if n := s.m.files[f]; !n.dir && n.readable(s.user) {
					search(f+":", n.data)
				}
			}
			continue
		}
		text, code := s.read("grep", []string{t}, "")
		if code != 0 {
			out.WriteString(text)
			continue
		}
		search("", text)
	}
	if out.Len() == 0 {
		return "", 1
	}
	return out.String(), 0
}

// lines reads the input of head and tail and the number of lines asked for.
func (s *Shell) lines(tool, flags string, args []string, stdin string) ([]string, int, int) {
	n, count := 10, strings.TrimPrefix(flags, "n")
	if count == "" && flags == "n" && len(args) > 0 {
		count, args = args[0], args[1:]
	}
	if v, err := strconv.Atoi(count); err == nil {
		n = max(0, v)
	}
	text, code := s.read(tool, args, stdin)
	lines := strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n")
	return lines, min(n, len(lines)), code
}

func head(s *Shell, flags string, args []string, stdin string) (string, int) {
	lines, n, code := s.lines("head", flags, args, stdin)
	return endLine(strings.Join(lines[:n], "")), code
}

func tail(s *Shell, flags string, args []string, stdin string) (string, int) {
	lines, n, code := s.lines("tail", flags, args, stdin)
	return endLine(strings.Join(lines[len(lines)-n:], "")), code
}

func endLine(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func wc(s *Shell, flags string, args []string, stdin string) (string, int) {
	text, code := s.read("wc", args, stdin)
	if code != 0 {
		return text, code
	}
	if flags == "l" {
		return strconv.Itoa(strings.Count(text, "\n")) + "\n", 0
	}
	return fmt.Sprintf("%7d %7d %7d\n", strings.Count(text, "\n"), len(strings.Fields(text)), len(text)), 0
}

func ps(*Shell, string, []string, string) (string, int) {
	return "USER         PID %CPU %MEM COMMAND\nroot           1  0.0  0.1 /sbin/init\nroot         611  0.0  0.1 sshd: /usr/sbin/sshd -D\nwww-data     902  0.3  0.4 nginx: worker process\ndeploy      1183 97.4 61.2 /var/www/app/venv/bin/python3 manage.py runworker\ndeploy      1201  1.1  3.0 gunicorn: worker [app]\nroot        1544  0.0  0.1 /usr/sbin/cron -f\n", 0
}

func ports(s *Shell, _ string, _ []string, _ string) (string, int) {
	return fmt.Sprintf("State   Local Address:Port    Peer Address:Port\nLISTEN  0.0.0.0:22            0.0.0.0:*\nLISTEN  127.0.0.1:8000        0.0.0.0:*\nLISTEN  0.0.0.0:9200          0.0.0.0:*\nESTAB   %s.11:48122      %s.12:5432\nESTAB   %s.11:51730      %s.13:6379\n", s.m.world.Subnet, s.m.world.Subnet, s.m.world.Subnet, s.m.world.Subnet), 0
}

func systemctl(_ *Shell, _ string, args []string, _ string) (string, int) {
	if len(args) > 0 && args[0] == "status" {
		return "● app.service - Production app\n     Active: active (running)\n   Main PID: 1183 (python3)\n     Status: \"degraded: OSError: [Errno 28] " + noSpace + "\"\n", 0
	}
	return "Failed to run job: " + noSpace + "\nSee \"systemctl status app.service\" and \"journalctl -xe\" for details.\n", 1
}

func kill(_ *Shell, _ string, args []string, _ string) (string, int) {
	if len(args) == 0 {
		return "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ...\n", 2
	}
	return "bash: kill: (" + args[len(args)-1] + ") - Operation not permitted\n", 1
}

func encode64(s *Shell, flags string, args []string, stdin string) (string, int) {
	text, code := s.read("base64", args, stdin)
	if code != 0 {
		return text, code
	}
	if strings.HasPrefix(flags, "d") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil {
			return "base64: invalid input\n", 1
		}
		return string(raw), 0
	}
	return base64.StdEncoding.EncodeToString([]byte(text)) + "\n", 0
}

func stat(s *Shell, _ string, args []string, _ string) (string, int) {
	if len(args) == 0 {
		return "stat: missing operand\n", 1
	}
	n := s.m.files[s.abs(args[0])]
	if n == nil {
		return "stat: cannot statx '" + args[0] + "': No such file or directory\n", 1
	}
	return fmt.Sprintf("  File: %s\n  Size: %d\nAccess: (%s)  Uid: %s\nModify: %s\n", args[0], n.size, n.mode, n.owner, n.mtime.Format(time.RFC3339)), 0
}

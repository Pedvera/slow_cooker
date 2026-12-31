package sshd

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/msoedov/slow_cooker/internal/bait"
)

type node struct {
	dir   bool
	data  string
	size  int64 // shown size, which may be far larger than data
	owner string
	mode  string
	mtime time.Time
}

// files is a pretend file system: a flat map from absolute path to node.
type files map[string]*node

func newFiles(w bait.World, now time.Time) files {
	fs := files{}
	day := now.Add(-26 * time.Hour)
	add := func(p, owner, mode, data string, size int64) {
		for d := path.Dir(p); fs[d] == nil; d = path.Dir(d) {
			fs[d] = &node{dir: true, size: 4096, owner: "root", mode: "drwxr-xr-x", mtime: day}
			if d == "/" {
				break
			}
		}
		fs[p] = &node{data: data, size: max(size, int64(len(data))), owner: owner, mode: mode, mtime: day}
	}
	dir := func(p, owner, mode string) {
		add(p+"/x", owner, "", "", 0)
		delete(fs, p+"/x")
		fs[p].owner, fs[p].mode = owner, mode
	}
	const rw, priv = "-rw-r--r--", "-rw-------"
	add("/etc/passwd", "root", rw, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\npostgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\ndeploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n", 0)
	add("/etc/shadow", "root", "-rw-r-----", "", 1204)
	add("/etc/hosts", "root", rw, w.Hosts(), 0)
	add("/etc/hostname", "root", rw, "app-01\n", 0)
	add("/etc/os-release", "root", rw, "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\nID_LIKE=debian\n", 0)
	add("/etc/crontab", "root", rw, "SHELL=/bin/sh\n0 3 * * * root /opt/scripts/backup.sh\n*/5 * * * * deploy /opt/scripts/sync.sh\n", 0)
	add("/opt/scripts/backup.sh", "root", "-rwxr-xr-x", fmt.Sprintf("#!/bin/bash\nset -e\nPGPASSWORD='%s' pg_dump -h db-01.internal -U app app_production > /var/backups/db.sql\nzip -r /var/backups/latest.zip /var/backups/db.sql /var/www/app\n", w.DBPassword), 0)
	add("/opt/scripts/sync.sh", "root", "-rwxr-xr-x", fmt.Sprintf("#!/bin/bash\ncurl -s -H 'Authorization: Bearer %s' https://vault.internal/v1/sync\n", w.APIToken), 0)
	add("/home/deploy/.bash_history", "deploy", priv, "df -h\nsudo systemctl restart app\ntail -f /var/log/app/debug.log\npsql -h db-01.internal -U app app_production\nssh jenkins.internal\nrm /var/log/app/debug.log.1\ndf -h\naws s3 ls\nexit\n", 0)
	add("/home/deploy/.bashrc", "deploy", rw, "export HISTSIZE=1000\nalias ll='ls -la'\n", 0)
	dir("/home/deploy/.aws", "deploy", "drwx------")
	dir("/home/deploy/.ssh", "deploy", "drwx------")
	add("/home/deploy/.aws/credentials", "deploy", priv, w.AWSCredentials(), 0)
	add("/home/deploy/.ssh/config", "deploy", priv, w.SSHConfig(), 0)
	add("/home/deploy/.ssh/known_hosts", "deploy", rw, "", 0)
	add("/home/deploy/TODO.txt", "deploy", rw, "- disk full AGAIN, app writes debug.log until / is at 100%\n- move /var/backups to s3 once there is space for the archive\n- rotate db password after the migration\n- vault token expired: run tetris and pass the anti-bot check to get a new one\n", 0)
	add("/var/www/app/.env", "deploy", priv, w.Env("django"), 0)
	add("/var/www/app/manage.py", "deploy", "-rwxr-xr-x", "#!/usr/bin/env python3\nimport os, sys\nfrom django.core.management import execute_from_command_line\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings.production')\nexecute_from_command_line(sys.argv)\n", 0)
	add("/var/log/app/debug.log", "deploy", rw, strings.Repeat("ERROR OSError: [Errno 28] No space left on device: '/var/www/app/tmp/session'\n", 40), 18_253_611_008)
	add("/var/log/app/debug.log.1", "deploy", rw, strings.Repeat("WARN retrying connection to redis-01.internal:6379\n", 40), 9_663_676_416)
	add("/var/log/syslog", "root", "-rw-r-----", "", 48_113_920)
	add("/var/log/auth.log", "root", "-rw-r-----", "", 2_113_920)
	add("/var/backups/db.sql", "root", rw, "", 4_200_000_000)
	add("/var/backups/latest.zip", "root", rw, "", 4_700_000_000)
	dir("/var/www/app/tmp", "deploy", "drwxr-xr-x")
	dir("/home/deploy", "deploy", "drwxr-xr-x")
	dir("/root", "root", "drwx------")
	dir("/tmp", "root", "drwxrwxrwt")
	for _, d := range []string{"/bin", "/usr/bin", "/usr/local", "/proc", "/dev", "/mnt", "/srv"} {
		dir(d, "root", "drwxr-xr-x")
	}
	add("/proc/version", "root", rw, "Linux version 5.15.0-105-generic (buildd@lcy02-amd64-033) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #115-Ubuntu SMP x86_64 GNU/Linux\n", 0)
	var cpu strings.Builder
	for i := range 4 {
		fmt.Fprintf(&cpu, "processor\t: %d\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz\ncpu MHz\t\t: 2900.000\ncache size\t: 49152 KB\nphysical id\t: 0\ncore id\t\t: %d\ncpu cores\t: 4\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm fsgsbase bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap clflushopt clwb xsaveopt xsavec xgetbv1 arat md_clear\n\n", i, i)
	}
	add("/proc/cpuinfo", "root", rw, cpu.String(), 0)
	add("/proc/meminfo", "root", rw, "MemTotal:        8145632 kB\nMemFree:          121004 kB\nMemAvailable:     198112 kB\nBuffers:           18220 kB\nCached:           304288 kB\nSwapCached:            0 kB\nActive:          6984520 kB\nInactive:         812912 kB\nShmem:             18220 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n", 0)
	return fs
}

func (fs files) children(dir string) []string {
	var out []string
	for p := range fs {
		if p != "/" && path.Dir(p) == dir {
			out = append(out, path.Base(p))
		}
	}
	slices.Sort(out)
	return out
}

func (fs files) under(dir string) []string {
	prefix := strings.TrimSuffix(dir, "/") + "/"
	var out []string
	for p := range fs {
		if p == dir || strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (fs files) total(dir string) int64 {
	var n int64
	for _, p := range fs.under(dir) {
		n += fs[p].size
	}
	return n
}

func (n *node) readable(user string) bool {
	return user == "root" || n.owner == user || n.mode[7] == 'r'
}

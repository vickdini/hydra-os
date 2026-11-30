/*
 * fcprobe: Group FC's (wave 13) FreeBSD checks, one line each ("ok NAME" / "FAIL NAME ...").
 *   fcprobe [name...]   (no name: all)
 * - flags: F_GETFL/F_SETFL keep O_NONBLOCK/O_APPEND on /dev/null, a file and a pipe; FIOASYNC
 *   on /dev/null is EINVAL; O_EXEC shows in F_GETFL
 * - kinfo: fcntl(F_KINFO) on a file, a pipe, a kqueue; kinfo_getfile lists them
 * - procfork: EVFILT_PROC NOTE_FORK|NOTE_EXEC|NOTE_EXIT, NOTE_TRACK/NOTE_CHILD
 * - vnode: EVFILT_VNODE NOTE_WRITE, NOTE_RENAME, directory NOTE_LINK, wakes quickly
 * - fifo: fifo kevent data and EOF; FIONREAD on the write end
 * - reaper: procctl(PROC_REAP_ACQUIRE/STATUS/GETPIDS/KILL)
 * - pty: openpty works, the slave is a terminal
 */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/filio.h>
#include <sys/procctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(name, cond, ...) do { if (cond) printf("ok %s\n", name); else { fails++; printf("FAIL %s: ", name); printf(__VA_ARGS__); printf("\n"); } } while (0)

static double now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void flags_one(const char *what, int fd, int acc)
{
	char n[64];
	int f1 = fcntl(fd, F_GETFL);
	snprintf(n, sizeof n, "flags-%s-acc", what);
	CHECK(n, (f1 & (O_ACCMODE | O_EXEC)) == acc && !(f1 & O_NONBLOCK), "F_GETFL %#x want acc %#x", f1, acc);
	fcntl(fd, F_SETFL, f1 | O_NONBLOCK);
	int f2 = fcntl(fd, F_GETFL);
	snprintf(n, sizeof n, "flags-%s-nonblock", what);
	CHECK(n, f2 == (f1 | O_NONBLOCK), "after F_SETFL O_NONBLOCK: %#x want %#x", f2, f1 | O_NONBLOCK);
	fcntl(fd, F_SETFL, f1 | O_APPEND);
	int f3 = fcntl(fd, F_GETFL);
	snprintf(n, sizeof n, "flags-%s-append", what);
	CHECK(n, f3 == (f1 | O_APPEND), "after F_SETFL O_APPEND: %#x want %#x", f3, f1 | O_APPEND);
	fcntl(fd, F_SETFL, f1);
}

static void t_flags(void)
{
	int fd = open("/dev/null", O_RDONLY);
	flags_one("null-ro", fd, O_RDONLY);
	int val = 1;
	errno = 0;
	int r = ioctl(fd, FIOASYNC, &val);
	CHECK("fioasync-null", r == -1 && errno == EINVAL, "ioctl FIOASYNC = %d errno %d", r, errno);
	close(fd);
	fd = open("/dev/null", O_WRONLY);
	flags_one("null-wo", fd, O_WRONLY);
	close(fd);
	fd = open("/tmp/fcprobe.f", O_RDWR | O_CREAT | O_TRUNC, 0644);
	flags_one("file", fd, O_RDWR);
	close(fd);
	int p[2];
	pipe(p);
	flags_one("pipe", p[0], O_RDWR);
	close(p[0]);
	close(p[1]);
	fd = open("/bin/sh", O_EXEC);
	int f = fcntl(fd, F_GETFL);
	CHECK("flags-exec", fd >= 0 && (f & (O_ACCMODE | O_EXEC)) == O_EXEC, "fd %d F_GETFL %#x", fd, f);
	close(fd);
}

static void t_kinfo(void)
{
	struct kinfo_file kf;
	int fd = open("/tmp/fcprobe.f", O_RDWR | O_CREAT, 0644);
	write(fd, "abc", 3);
	memset(&kf, 0, sizeof kf);
	kf.kf_structsize = sizeof kf;
	int r = fcntl(fd, F_KINFO, &kf);
	CHECK("kinfo-file", r == 0 && kf.kf_type == KF_TYPE_VNODE && kf.kf_offset == 3 && strstr(kf.kf_path, "fcprobe.f") != NULL,
	    "r %d errno %d type %d off %jd path '%s'", r, errno, kf.kf_type, (intmax_t)kf.kf_offset, kf.kf_path);
	struct stat sb;
	fstat(fd, &sb);
	CHECK("kinfo-file-attrs", kf.kf_un.kf_file.kf_file_fileid == sb.st_ino && kf.kf_un.kf_file.kf_file_size == (uint64_t)sb.st_size &&
	    kf.kf_un.kf_file.kf_file_mode == (sb.st_mode & 0xffff) && kf.kf_un.kf_file.kf_file_type == KF_VTYPE_VREG,
	    "fileid %ju/%ju size %ju/%jd mode %o/%o vtype %d", (uintmax_t)kf.kf_un.kf_file.kf_file_fileid, (uintmax_t)sb.st_ino,
	    (uintmax_t)kf.kf_un.kf_file.kf_file_size, (intmax_t)sb.st_size, kf.kf_un.kf_file.kf_file_mode, sb.st_mode, kf.kf_un.kf_file.kf_file_type);
	int kq = kqueue();
	memset(&kf, 0, sizeof kf);
	kf.kf_structsize = sizeof kf;
	r = fcntl(kq, F_KINFO, &kf);
	CHECK("kinfo-kqueue", r == 0 && kf.kf_type == KF_TYPE_KQUEUE, "r %d type %d", r, kf.kf_type);
	int p[2];
	pipe(p);
	memset(&kf, 0, sizeof kf);
	kf.kf_structsize = sizeof kf;
	r = fcntl(p[0], F_KINFO, &kf);
	CHECK("kinfo-pipe", r == 0 && kf.kf_type == KF_TYPE_PIPE, "r %d type %d", r, kf.kf_type);
	int cnt = 0, seen = 0;
	struct kinfo_file *all = kinfo_getfile(getpid(), &cnt);
	for (int i = 0; all && i < cnt; i++)
		if (all[i].kf_fd == fd || all[i].kf_fd == kq || all[i].kf_fd == p[1])
			seen++;
	CHECK("kinfo-getfile", all != NULL && seen == 3, "all %p cnt %d seen %d errno %d", (void *)all, cnt, seen, errno);
	free(all);
	close(fd);
	close(kq);
	close(p[0]);
	close(p[1]);
}

static void t_procfork(void)
{
	int kq = kqueue();
	int go[2];
	pipe(go);
	pid_t pid = fork();
	if (pid == 0) {
		char c;
		read(go[0], &c, 1);
		pid_t g = fork();
		if (g == 0)
			_exit(3);
		waitpid(g, NULL, 0);
		execl("/usr/bin/true", "true", (char *)NULL);
		_exit(1);
	}
	struct kevent ev;
	EV_SET(&ev, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_FORK | NOTE_EXEC | NOTE_TRACK, 0, NULL);
	int r = kevent(kq, &ev, 1, NULL, 0, NULL);
	write(go[1], "x", 1);
	unsigned got = 0;
	int child = 0, exits = 0;
	double t0 = now();
	struct timespec to = { 5, 0 };
	while (now() - t0 < 5 && exits < 2) {
		struct kevent out[4];
		int n = kevent(kq, NULL, 0, out, 4, &to);
		if (n <= 0)
			break;
		for (int i = 0; i < n; i++) {
			got |= out[i].fflags & (NOTE_FORK | NOTE_EXEC | NOTE_EXIT);
			if (out[i].fflags & NOTE_CHILD)
				child = out[i].data == pid;
			if (out[i].fflags & NOTE_EXIT)
				exits++;
		}
	}
	double dt = now() - t0;
	waitpid(pid, NULL, 0);
	CHECK("procfork", r == 0 && got == (NOTE_FORK | NOTE_EXEC | NOTE_EXIT), "r %d got %#x", r, got);
	CHECK("proctrack", child && exits == 2, "child %d exits %d", child, exits);
	CHECK("procfast", dt < 1.0, "took %.3f s", dt);
	close(kq);
}

static int wait_vnode(int kq, unsigned *ff, double *dt)
{
	struct kevent out;
	struct timespec to = { 2, 0 };
	double t0 = now();
	int n = kevent(kq, NULL, 0, &out, 1, &to);
	*dt = now() - t0;
	*ff = n > 0 ? out.fflags : 0;
	return n;
}

static void t_vnode(void)
{
	unsigned ff;
	double dt;
	int kq = kqueue();
	int fd = open("/tmp/fcprobe.v", O_RDWR | O_CREAT | O_TRUNC, 0644);
	struct kevent ev;
	EV_SET(&ev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_EXTEND | NOTE_RENAME | NOTE_ATTRIB | NOTE_DELETE, 0, NULL);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	if (fork() == 0) {
		usleep(300000);
		int w = open("/tmp/fcprobe.v", O_WRONLY | O_APPEND);
		write(w, "hello", 5);
		_exit(0);
	}
	int n = wait_vnode(kq, &ff, &dt);
	wait(NULL);
	CHECK("vnode-write", n == 1 && (ff & NOTE_WRITE), "n %d ff %#x", n, ff);
	CHECK("vnode-wakes", n == 1 && dt < 0.39, "took %.3f s (a 100 ms poll would show as up to 0.4)", dt);
	rename("/tmp/fcprobe.v", "/tmp/fcprobe.v2");
	n = wait_vnode(kq, &ff, &dt);
	CHECK("vnode-rename", n == 1 && (ff & NOTE_RENAME), "n %d ff %#x", n, ff);
	unlink("/tmp/fcprobe.v2");
	n = wait_vnode(kq, &ff, &dt);
	CHECK("vnode-delete", n == 1 && (ff & NOTE_DELETE), "n %d ff %#x", n, ff);
	close(fd);
	mkdir("/tmp/fcprobe.d", 0755);
	int d = open("/tmp/fcprobe.d", O_RDONLY | O_DIRECTORY);
	EV_SET(&ev, d, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_LINK, 0, NULL);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	close(open("/tmp/fcprobe.d/f", O_CREAT | O_WRONLY, 0644));
	n = wait_vnode(kq, &ff, &dt);
	CHECK("dir-file-nolink", n == 1 && (ff & NOTE_WRITE) && !(ff & NOTE_LINK), "n %d ff %#x", n, ff);
	mkdir("/tmp/fcprobe.d/sub", 0755);
	n = wait_vnode(kq, &ff, &dt);
	CHECK("dir-subdir-link", n == 1 && (ff & NOTE_LINK), "n %d ff %#x", n, ff);
	unlink("/tmp/fcprobe.d/f");
	rmdir("/tmp/fcprobe.d/sub");
	close(d);
	rmdir("/tmp/fcprobe.d");
	close(kq);
}

static void t_fifo(void)
{
	unlink("/tmp/fcprobe.fifo");
	mkfifo("/tmp/fcprobe.fifo", 0600);
	int r = open("/tmp/fcprobe.fifo", O_RDONLY | O_NONBLOCK);
	int w = open("/tmp/fcprobe.fifo", O_WRONLY | O_NONBLOCK);
	int kq = kqueue();
	struct kevent ev, out;
	EV_SET(&ev, w, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	struct timespec z = { 0, 0 };
	int n = kevent(kq, NULL, 0, &out, 1, &z);
	CHECK("fifo-write-data", n == 1 && out.data == 16384, "n %d data %jd", n, (intmax_t)out.data);
	write(w, "abcd", 4);
	int nr = -1;
	int e = ioctl(w, FIONREAD, &nr);
	CHECK("fifo-fionread-w", e == 0 && nr == 0, "ioctl %d errno %d nr %d", e, errno, nr);
	e = fchmod(w, 0644);
	CHECK("fifo-fchmod", e == 0, "fchmod %d errno %d", e, errno);
	close(w);
	EV_SET(&ev, r, EVFILT_READ, EV_ADD, 0, 0, NULL);
	kevent(kq, &ev, 1, NULL, 0, NULL);
	n = kevent(kq, NULL, 0, &out, 1, &z);
	CHECK("fifo-read-eof", n == 1 && out.data == 4 && (out.flags & EV_EOF), "n %d data %jd flags %#x", n, (intmax_t)out.data, out.flags);
	close(r);
	close(kq);
	/* a reader that opens while a writer is attached sees the hang-up when it leaves */
	int r1 = open("/tmp/fcprobe.fifo", O_RDONLY | O_NONBLOCK);
	w = open("/tmp/fcprobe.fifo", O_WRONLY | O_NONBLOCK);
	int r2 = open("/tmp/fcprobe.fifo", O_RDONLY | O_NONBLOCK);
	close(r1);
	close(w);
	struct pollfd pf = { .fd = r2, .events = POLLIN };
	usleep(100000);
	n = poll(&pf, 1, 1000);
	CHECK("fifo-hup-writer-first", n == 1 && (pf.revents & POLLHUP), "poll %d revents %#x", n, pf.revents);
	/* a reader opened after the last writer left sees no hang-up */
	int r3 = open("/tmp/fcprobe.fifo", O_RDONLY | O_NONBLOCK);
	pf.fd = r3;
	pf.revents = 0;
	n = poll(&pf, 1, 0);
	CHECK("fifo-nohup-late-reader", n == 0, "poll %d revents %#x", n, pf.revents);
	close(r2);
	close(r3);
	unlink("/tmp/fcprobe.fifo");
}

static void t_reaper(void)
{
	int r = procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL);
	pid_t mid = fork();
	if (mid == 0) {
		for (int i = 0; i < 2; i++)
			if (fork() == 0) {
				pause();
				_exit(0);
			}
		_exit(0); /* the grandchildren go to the reaper */
	}
	waitpid(mid, NULL, 0);
	usleep(200000);
	struct procctl_reaper_status st;
	memset(&st, 0, sizeof st);
	int s = procctl(P_PID, getpid(), PROC_REAP_STATUS, &st);
	CHECK("reap-status", r == 0 && s == 0 && st.rs_children == 2 && st.rs_descendants == 2, "acq %d st %d children %u desc %u", r, s, st.rs_children, st.rs_descendants);
	struct procctl_reaper_pidinfo pi[8];
	struct procctl_reaper_pids rp = { .rp_count = 8, .rp_pids = pi };
	memset(pi, 0, sizeof pi);
	s = procctl(P_PID, getpid(), PROC_REAP_GETPIDS, &rp);
	int listed = 0;
	for (int i = 0; i < 8; i++)
		if (pi[i].pi_flags & REAPER_PIDINFO_VALID)
			listed++;
	CHECK("reap-getpids", s == 0 && listed == 2, "s %d listed %d", s, listed);
	struct procctl_reaper_kill rk = { .rk_sig = SIGTERM };
	s = procctl(P_PID, getpid(), PROC_REAP_KILL, &rk);
	int reaped = 0;
	for (int i = 0; i < 20 && reaped < 2; i++) {
		if (waitpid(-1, NULL, WNOHANG) > 0)
			reaped++;
		else
			usleep(50000);
	}
	CHECK("reap-kill", s == 0 && rk.rk_killed == 2 && reaped == 2, "s %d errno %d killed %u reaped %d", s, errno, rk.rk_killed, reaped);
	procctl(P_PID, getpid(), PROC_REAP_RELEASE, NULL);
}

static void t_pty(void)
{
	int m, s;
	char name[64];
	int r = openpty(&m, &s, name, NULL, NULL);
	CHECK("pty-open", r == 0, "openpty %d errno %d (%s)", r, errno, strerror(errno));
	if (r != 0)
		return;
	CHECK("pty-isatty", isatty(s), "slave %s not a terminal", name);
	struct winsize ws = { 30, 100, 0, 0 }, back;
	ioctl(m, TIOCSWINSZ, &ws);
	ioctl(s, TIOCGWINSZ, &back);
	CHECK("pty-winsz", back.ws_row == 30 && back.ws_col == 100, "rows %d cols %d", back.ws_row, back.ws_col);
	/* login_tty in a child (script(1), forkpty): setsid, TIOCSCTTY, the slave as 0/1/2 */
	int pp[2];
	pipe(pp);
	pid_t c = fork();
	if (c == 0) {
		close(m);
		int out = dup(pp[1]);
		pid_t sid = setsid();
		int e1 = errno;
		pid_t gs = getsid(0);
		int r1 = tcsetsid(s, sid);
		int e2 = errno;
		char msg[160];
		snprintf(msg, sizeof msg, "setsid %d (errno %d) getsid %d tcsetsid %d (errno %d) pid %d", (int)sid, e1, (int)gs, r1, e2, (int)getpid());
		int r = login_tty(s);
		snprintf(msg + strlen(msg), sizeof msg - strlen(msg), " login_tty %d isatty0 %d", r, isatty(0));
		write(out, msg, strlen(msg) + 1);
		_exit(0);
	}
	close(pp[1]);
	char buf[200] = "";
	read(pp[0], buf, sizeof buf - 1);
	waitpid(c, NULL, 0);
	CHECK("pty-login-tty", strstr(buf, "login_tty 0 isatty0 1") != NULL, "%s", buf);
	close(pp[0]);
	close(m);
	close(s);
}

int main(int argc, char **argv)
{
	struct { const char *n; void (*f)(void); } t[] = {
		{ "flags", t_flags }, { "kinfo", t_kinfo }, { "procfork", t_procfork }, { "vnode", t_vnode },
		{ "fifo", t_fifo }, { "reaper", t_reaper }, { "pty", t_pty },
	};
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		int want = argc < 2;
		for (int a = 1; a < argc; a++)
			want |= strcmp(argv[a], t[i].n) == 0;
		if (want)
			t[i].f();
	}
	printf("fcprobe: %d failed\n", fails);
	return fails != 0;
}

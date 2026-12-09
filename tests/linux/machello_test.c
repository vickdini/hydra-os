/* machello (wave15 GN): the suite's milestone (c) test. A Linux program carrying the macOS
 * root (make-macos-root.sh: Darling's dyld and libSystem built for Hydra, plus hello and
 * macthreads) that unpacks it into a fresh directory and runs, chrooted there (as root):
 *   /bin/hello one two   -> "hello from macOS libSystem (argc=3, pid=N)", status 0
 *   /bin/macthreads      -> "macthreads: PASS", status 0 (threads, psynch/ulock, nanosleep,
 *                           kqueue in the three kevent layouts, proc_info)
 * wave15 GO adds (mach-server, workqueues, signals, milestone d):
 *   /bin/macipc          -> "MACIPC PASS" (ports, rights, messages, notifications, semaphores)
 *   /bin/macdispatch     -> "MACDISPATCH PASS" (libdispatch's global queues on workqueue threads)
 *   /bin/macsignals      -> "MACSIGNALS PASS" (SIGALRM/SIGINT/SIGUSR1 to the right thread)
 *   /bin/sh -c 'ls -l /; echo hi', echo, cat, env (Darling's bash, file_cmds, text_cmds)
 * Built by tools/personality/build-machello.sh into esp/bin/machello.elf. Prints
 * "MACHELLO PASS" or "FAIL: ..." lines; exit status 0 only on PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ROOT_TGZ
#error "build with -DROOT_TGZ=\"path/to/macos-root.tar.gz\""
#endif

__asm__(".section .rodata\n"
        ".global root_tgz\n"
        ".global root_tgz_end\n"
        ".balign 16\n"
        "root_tgz:\n"
        ".incbin \"" ROOT_TGZ "\"\n"
        "root_tgz_end:\n"
        ".previous\n");
extern const unsigned char root_tgz[], root_tgz_end[];

static int failures;
#define FAIL(...) do { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } while (0)

/* Runs argv chrooted in dir; its output (stdout and stderr) into buf. Answers the wait status. */
static int run_in(const char *dir, char *const argv[], char *buf, size_t len)
{
	int p[2];
	if (pipe(p) != 0)
		return -1;
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		dup2(p[1], 1);
		dup2(p[1], 2);
		close(p[0]);
		if (chroot(dir) != 0 || chdir("/") != 0) {
			printf("chroot %s: %s\n", dir, strerror(errno));
			_exit(126);
		}
		char *envp[] = { "PATH=/bin:/usr/bin", "HOME=/", NULL };
		execve(argv[0], argv, envp);
		printf("exec %s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	close(p[1]);
	size_t n = 0;
	ssize_t r;
	char sink[512];
	/* wave15 GO: keep draining past a full buffer, or a chatty child blocks on the pipe */
	while ((r = n + 1 < len ? read(p[0], buf + n, len - 1 - n) : read(p[0], sink, sizeof sink)) > 0)
		if (n + 1 < len)
			n += (size_t)r;
	buf[n] = 0;
	close(p[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	return st;
}

int main(int argc, char **argv)
{
	const char *base = argc > 1 ? argv[1] : "/tmp/machello.d";
	char cmd[512], tgz[256], out[8192];
	if (geteuid() != 0) {
		printf("FAIL: run as root (chroot)\n");
		return 1;
	}
	snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s'", base, base);
	if (system(cmd) != 0) {
		printf("FAIL: cannot make %s\n", base);
		return 1;
	}
	snprintf(tgz, sizeof tgz, "%s/root.tgz", base);
	int fd = open(tgz, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	size_t sz = (size_t)(root_tgz_end - root_tgz);
	if (fd < 0 || write(fd, root_tgz, sz) != (ssize_t)sz || close(fd) != 0) {
		printf("FAIL: cannot write %s\n", tgz);
		return 1;
	}
	snprintf(cmd, sizeof cmd, "mkdir -p '%s/root' && tar -xzf '%s' -C '%s/root' && rm -f '%s'", base, tgz, base, tgz);
	if (system(cmd) != 0) {
		printf("FAIL: cannot unpack the macOS root\n");
		return 1;
	}
	char root[300];
	snprintf(root, sizeof root, "%s/root", base);
	printf("macOS root: %zu bytes unpacked into %s\n", sz, root);

	char *hello[] = { "/bin/hello", "one", "two", NULL };
	int st = run_in(root, hello, out, sizeof out);
	printf("--- hello (status %#x)\n%s", st, out);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
		FAIL("hello: status %#x", st);
	if (!strstr(out, "hello from macOS libSystem (argc=3, pid="))
		FAIL("hello: no greeting");

	char *thr[] = { "/bin/macthreads", NULL };
	st = run_in(root, thr, out, sizeof out);
	printf("--- macthreads (status %#x)\n%s", st, out);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
		FAIL("macthreads: status %#x", st);
	if (!strstr(out, "macthreads: PASS"))
		FAIL("macthreads: no PASS");

	// wave15 GO begin
	struct { char *argv[5]; const char *want[3]; } more[] = {
		{ { "/bin/macipc", NULL }, { "MACIPC PASS" } },
		{ { "/bin/macdispatch", NULL }, { "MACDISPATCH PASS" } },
		{ { "/bin/macsignals", NULL }, { "MACSIGNALS PASS" } },
		{ { "/bin/sh", "-c", "ls -l /; echo hi", NULL }, { "drwxr-xr-x", " bin\n", "\nhi\n" } },
		{ { "/bin/sh", "-c", "/bin/echo abc > /tmp/f; /bin/cat /tmp/f; /bin/env -i A=1 /bin/env", NULL }, { "abc\n", "A=1\n" } },
	};
	for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) {
		st = run_in(root, more[i].argv, out, sizeof out);
		printf("--- %s%s%s (status %#x)\n%s", more[i].argv[0], more[i].argv[1] ? " " : "", more[i].argv[1] ? more[i].argv[1] : "", st, out);
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
			FAIL("%s: status %#x", more[i].argv[0], st);
		for (int k = 0; k < 3 && more[i].want[k]; k++)
			if (!strstr(out, more[i].want[k]))
				FAIL("%s: no \"%s\"", more[i].argv[0], more[i].want[k]);
	}
	// wave15 GO end

	snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
	if (system(cmd) != 0)
		printf("note: %s left behind\n", base);
	if (failures) {
		printf("MACHELLO FAIL (%d)\n", failures);
		return 1;
	}
	printf("MACHELLO PASS\n");
	return 0;
}

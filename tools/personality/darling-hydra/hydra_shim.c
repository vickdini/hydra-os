/*
 * Hydra OS (wave15 GN): libsystem_kernel without Darling's Linux emulation.
 *
 * Built into libsystem_kernel (and dyld's static copy of it) only when Darling is configured
 * with -DHYDRA=ON (tools/personality/darling-hydra.py puts this file into
 * xnu/libsyscall/hydra/). Every system call of libsystem_kernel is then XNU libsyscall's own
 * stub (the `syscall` instruction with the class in rax), trapping into Hydra's macOS
 * personality. Darling's other libraries (dyld, libc, libSystem's initializer) still call a
 * few private functions that its emulation exported; they are answered here, without any
 * Linux system call:
 *
 *   __darling_get_system_config   dyld: no code-signing configuration (dyld allows everything,
 *                                 as with Darling's default configuration)
 *   __darling_mseal_range         dyld: never called without that configuration; -ENOSYS
 *   sigexc_setup                  dyld: Darling's signal-to-Mach-exception bridge; Hydra's
 *                                 kernel delivers BSD signals itself
 *   __darling_nanosleep           libc's nanosleep/usleep: XNU's __semwait_signal with no
 *                                 semaphore (Hydra: a plain timed wait; ETIMEDOUT = slept)
 *   kqueue_atfork, kqueue_close,  libSystem's initializer hands them to libkernel: Darling's
 *   kqueue_closed_fd              user-space kqueue (libkqueue); Hydra's kqueue is the kernel's
 *   voucher_mach_msg_set, _clear, MIG user code (also in dyld's static copy): no vouchers
 *   _adopt, _revert               (set answers false, adopt answers no state)
 *   elfcalls_get_pointer          dyld's __dyld_get_elfcalls: no ELF loader on Hydra (NULL)
 *   __darling_sandbox_mark_applied,  libsystem_sandbox: no sandbox state is kept (Hydra's
 *   __darling_sandbox_is_applied     access control is the kernel's); never applied
 *
 * Copyright (c) 2026 Hydra OS contributors. Same licence as the file it sits beside
 * (APSL 2.0, as XNU's libsyscall).
 */

#include <stdint.h>
#include <sys/errno.h>

extern int *__error(void);
extern int __semwait_signal(int cond_sem, int mutex_sem, int timeout, int relative,
                            int64_t tv_sec, int32_t tv_nsec);
extern int __semwait_signal_nocancel(int cond_sem, int mutex_sem, int timeout, int relative,
                                     int64_t tv_sec, int32_t tv_nsec);

#define HYDRA_EXPORT __attribute__((visibility("default")))

HYDRA_EXPORT int __darling_get_system_config(void *config)
{
	(void)config;
	return -ENOSYS;
}

HYDRA_EXPORT int __darling_mseal_range(void *addr, unsigned long len, int prot)
{
	(void)addr;
	(void)len;
	(void)prot;
	return -ENOSYS;
}

HYDRA_EXPORT void sigexc_setup(void)
{
}

/* 0 when the time has passed, else the errno (EINTR: a signal handler ran) */
HYDRA_EXPORT int __darling_nanosleep(int cancelable, int64_t tv_sec, int32_t tv_nsec)
{
	int r;

	if (tv_sec < 0 || tv_nsec < 0 || tv_nsec >= 1000000000)
		return EINVAL;
	if (tv_sec == 0 && tv_nsec == 0)
		return 0;
	if (cancelable)
		r = __semwait_signal(0, 0, 1, 1, tv_sec, tv_nsec);
	else
		r = __semwait_signal_nocancel(0, 0, 1, 1, tv_sec, tv_nsec);
	if (r == 0)
		return 0;
	r = *__error();
	return r == ETIMEDOUT ? 0 : r;
}

HYDRA_EXPORT void kqueue_atfork(void)
{
}

HYDRA_EXPORT int kqueue_close(int kq)
{
	(void)kq;
	return 0;
}

HYDRA_EXPORT void kqueue_closed_fd(int fd)
{
	(void)fd;
}

/* Vouchers: no voucher is ever attached (Hydra has no voucher support yet). */
HYDRA_EXPORT int voucher_mach_msg_set(void *msg)
{
	(void)msg;
	return 0;
}

HYDRA_EXPORT void voucher_mach_msg_clear(void *msg)
{
	(void)msg;
}

HYDRA_EXPORT void *voucher_mach_msg_adopt(void *msg)
{
	(void)msg;
	return (void *)0;
}

HYDRA_EXPORT void voucher_mach_msg_revert(void *state)
{
	(void)state;
}

/* dyld's __dyld_get_elfcalls: Darling's bridge to Linux ELF libraries; none on Hydra. */
HYDRA_EXPORT void *elfcalls_get_pointer(void)
{
	return (void *)0;
}

/* libsystem_sandbox: Hydra keeps no per-process sandbox flag; nothing is ever "applied". */
HYDRA_EXPORT int __darling_sandbox_mark_applied(void)
{
	return 0;
}

HYDRA_EXPORT int __darling_sandbox_is_applied(int32_t pid, _Bool *applied)
{
	if (pid <= 0)
		return ESRCH;
	if (applied)
		*applied = 0;
	return 0;
}

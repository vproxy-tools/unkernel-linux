/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
/* These Linux entries take validated scalars. In particular, a host
 * userspace pointer is never passed to a guest uaccess implementation.
 */
#define NATIVE_SCALARS(X) \
	X(kill) X(getppid) X(getpgid) X(getsid) \
	X(prctl) X(getuid) X(geteuid) X(getgid) \
	X(getegid) X(setuid) X(setgid) X(setreuid) \
	X(setregid) X(setresuid) X(setresgid) X(setpgid) X(setsid) \
	X(reboot) X(fcntl) X(lseek) X(fsync) \
	X(fdatasync) X(flock) X(ftruncate) X(fallocate) X(fchmod) X(fchown) \
	X(fchdir) X(umask) X(listen) X(shutdown) \
	X(setns)

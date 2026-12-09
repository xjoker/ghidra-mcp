"""Cross-architecture Linux 6.x syscall tables and static resolution.

Supports x86_64, x86 (32-bit), aarch64, and arm (32-bit EABI).
Inspects only decoded instructions from Ghidra's Listing (never raw memory bytes)
to avoid data-section false positives, using Ghidra's SymbolicPropogator when
the JVM is active with a bounded backward in-block scan fallback.
"""

from __future__ import annotations

import re
import sys
from typing import Any

# Maximum number of instructions to scan backward in the pure-Python fallback.
_MAX_BACKWARD_STEPS = 16

# Wrapper symbol names recognized as libc syscall() entry points.
_SYSCALL_WRAPPER_NAMES = frozenset({"syscall", "__syscall", "_syscall"})


def _build_table(entries: list[tuple[int, str, str]]) -> dict[int, dict[str, Any]]:
    return {
        num: {"number": num, "name": name, "category": category}
        for num, name, category in entries
    }


# ---------------------------------------------------------------------------
# Curated Linux 6.x syscall tables (0..462)
# ---------------------------------------------------------------------------

X86_64_SYSCALLS: dict[int, dict[str, Any]] = _build_table(
    [
        (0, "read", "file"),
        (1, "write", "file"),
        (2, "open", "file"),
        (3, "close", "file"),
        (4, "stat", "file"),
        (5, "fstat", "file"),
        (6, "lstat", "file"),
        (7, "poll", "io"),
        (8, "lseek", "file"),
        (9, "mmap", "memory"),
        (10, "mprotect", "memory"),
        (11, "munmap", "memory"),
        (12, "brk", "memory"),
        (13, "rt_sigaction", "signal"),
        (14, "rt_sigprocmask", "signal"),
        (15, "rt_sigreturn", "signal"),
        (16, "ioctl", "file"),
        (17, "pread64", "file"),
        (18, "pwrite64", "file"),
        (19, "readv", "file"),
        (20, "writev", "file"),
        (21, "access", "file"),
        (22, "pipe", "ipc"),
        (23, "select", "io"),
        (24, "sched_yield", "process"),
        (25, "mremap", "memory"),
        (26, "msync", "memory"),
        (27, "mincore", "memory"),
        (28, "madvise", "memory"),
        (29, "shmget", "ipc"),
        (30, "shmat", "ipc"),
        (31, "shmctl", "ipc"),
        (32, "dup", "file"),
        (33, "dup2", "file"),
        (34, "pause", "signal"),
        (35, "nanosleep", "time"),
        (36, "getitimer", "time"),
        (37, "alarm", "time"),
        (38, "setitimer", "time"),
        (39, "getpid", "process"),
        (40, "sendfile", "file"),
        (41, "socket", "network"),
        (42, "connect", "network"),
        (43, "accept", "network"),
        (44, "sendto", "network"),
        (45, "recvfrom", "network"),
        (46, "sendmsg", "network"),
        (47, "recvmsg", "network"),
        (48, "shutdown", "network"),
        (49, "bind", "network"),
        (50, "listen", "network"),
        (51, "getsockname", "network"),
        (52, "getpeername", "network"),
        (53, "socketpair", "network"),
        (54, "setsockopt", "network"),
        (55, "getsockopt", "network"),
        (56, "clone", "process"),
        (57, "fork", "process"),
        (58, "vfork", "process"),
        (59, "execve", "exec"),
        (60, "exit", "process"),
        (61, "wait4", "process"),
        (62, "kill", "signal"),
        (63, "uname", "system"),
        (64, "semget", "ipc"),
        (65, "semop", "ipc"),
        (66, "semctl", "ipc"),
        (67, "shmdt", "ipc"),
        (68, "msgget", "ipc"),
        (69, "msgsnd", "ipc"),
        (70, "msgrcv", "ipc"),
        (71, "msgctl", "ipc"),
        (72, "fcntl", "file"),
        (73, "flock", "file"),
        (74, "fsync", "file"),
        (75, "fdatasync", "file"),
        (76, "truncate", "file"),
        (77, "ftruncate", "file"),
        (78, "getdents", "file"),
        (79, "getcwd", "file"),
        (80, "chdir", "file"),
        (81, "fchdir", "file"),
        (82, "rename", "file"),
        (83, "mkdir", "file"),
        (84, "rmdir", "file"),
        (85, "creat", "file"),
        (86, "link", "file"),
        (87, "unlink", "file"),
        (88, "symlink", "file"),
        (89, "readlink", "file"),
        (90, "chmod", "file"),
        (91, "fchmod", "file"),
        (92, "chown", "file"),
        (93, "fchown", "file"),
        (94, "lchown", "file"),
        (95, "umask", "process"),
        (96, "gettimeofday", "time"),
        (97, "getrlimit", "process"),
        (98, "getrusage", "process"),
        (99, "sysinfo", "system"),
        (100, "times", "time"),
        (101, "ptrace", "debug"),
        (102, "getuid", "cred"),
        (103, "syslog", "system"),
        (104, "getgid", "cred"),
        (105, "setuid", "cred"),
        (106, "setgid", "cred"),
        (107, "geteuid", "cred"),
        (108, "getegid", "cred"),
        (109, "setpgid", "process"),
        (110, "getppid", "process"),
        (111, "getpgrp", "process"),
        (112, "setsid", "process"),
        (113, "setreuid", "cred"),
        (114, "setregid", "cred"),
        (115, "getgroups", "cred"),
        (116, "setgroups", "cred"),
        (117, "setresuid", "cred"),
        (118, "getresuid", "cred"),
        (119, "setresgid", "cred"),
        (120, "getresgid", "cred"),
        (121, "getpgid", "process"),
        (122, "setfsuid", "cred"),
        (123, "setfsgid", "cred"),
        (124, "getsid", "process"),
        (125, "capget", "security"),
        (126, "capset", "security"),
        (127, "rt_sigpending", "signal"),
        (128, "rt_sigtimedwait", "signal"),
        (129, "rt_sigqueueinfo", "signal"),
        (130, "rt_sigsuspend", "signal"),
        (131, "sigaltstack", "signal"),
        (132, "utime", "file"),
        (133, "mknod", "file"),
        (135, "personality", "process"),
        (137, "statfs", "file"),
        (138, "fstatfs", "file"),
        (140, "getpriority", "process"),
        (141, "setpriority", "process"),
        (149, "mlock", "memory"),
        (150, "munlock", "memory"),
        (151, "mlockall", "memory"),
        (152, "munlockall", "memory"),
        (155, "pivot_root", "fs"),
        (157, "prctl", "process"),
        (158, "arch_prctl", "process"),
        (160, "setrlimit", "process"),
        (161, "chroot", "fs"),
        (162, "sync", "file"),
        (165, "mount", "fs"),
        (166, "umount2", "fs"),
        (169, "reboot", "system"),
        (170, "sethostname", "system"),
        (171, "setdomainname", "system"),
        (172, "iopl", "system"),
        (173, "ioperm", "system"),
        (175, "init_module", "module"),
        (176, "delete_module", "module"),
        (186, "gettid", "process"),
        (188, "setxattr", "file"),
        (191, "getxattr", "file"),
        (194, "listxattr", "file"),
        (197, "removexattr", "file"),
        (200, "tkill", "signal"),
        (201, "time", "time"),
        (202, "futex", "sync"),
        (203, "sched_setaffinity", "process"),
        (204, "sched_getaffinity", "process"),
        (213, "epoll_create", "io"),
        (217, "getdents64", "file"),
        (218, "set_tid_address", "process"),
        (221, "fadvise64", "file"),
        (228, "clock_gettime", "time"),
        (229, "clock_getres", "time"),
        (230, "clock_nanosleep", "time"),
        (231, "exit_group", "process"),
        (232, "epoll_wait", "io"),
        (233, "epoll_ctl", "io"),
        (234, "tgkill", "signal"),
        (246, "kexec_load", "system"),
        (247, "waitid", "process"),
        (248, "add_key", "security"),
        (249, "request_key", "security"),
        (250, "keyctl", "security"),
        (253, "inotify_init", "file"),
        (254, "inotify_add_watch", "file"),
        (255, "inotify_rm_watch", "file"),
        (257, "openat", "file"),
        (258, "mkdirat", "file"),
        (259, "mknodat", "file"),
        (260, "fchownat", "file"),
        (262, "newfstatat", "file"),
        (263, "unlinkat", "file"),
        (264, "renameat", "file"),
        (265, "linkat", "file"),
        (266, "symlinkat", "file"),
        (267, "readlinkat", "file"),
        (268, "fchmodat", "file"),
        (269, "faccessat", "file"),
        (270, "pselect6", "io"),
        (271, "ppoll", "io"),
        (272, "unshare", "namespace"),
        (273, "set_robust_list", "sync"),
        (274, "get_robust_list", "sync"),
        (275, "splice", "io"),
        (276, "tee", "io"),
        (277, "sync_file_range", "file"),
        (278, "vmsplice", "io"),
        (280, "utimensat", "file"),
        (281, "epoll_pwait", "io"),
        (282, "signalfd", "signal"),
        (283, "timerfd_create", "time"),
        (284, "eventfd", "ipc"),
        (285, "fallocate", "file"),
        (286, "timerfd_settime", "time"),
        (287, "timerfd_gettime", "time"),
        (288, "accept4", "network"),
        (289, "signalfd4", "signal"),
        (290, "eventfd2", "ipc"),
        (291, "epoll_create1", "io"),
        (292, "dup3", "file"),
        (293, "pipe2", "ipc"),
        (294, "inotify_init1", "file"),
        (295, "preadv", "file"),
        (296, "pwritev", "file"),
        (298, "perf_event_open", "debug"),
        (299, "recvmmsg", "network"),
        (300, "fanotify_init", "security"),
        (301, "fanotify_mark", "security"),
        (302, "prlimit64", "process"),
        (303, "name_to_handle_at", "file"),
        (304, "open_by_handle_at", "file"),
        (306, "syncfs", "file"),
        (307, "sendmmsg", "network"),
        (308, "setns", "namespace"),
        (309, "getcpu", "process"),
        (310, "process_vm_readv", "memory"),
        (311, "process_vm_writev", "memory"),
        (312, "kcmp", "process"),
        (313, "finit_module", "module"),
        (314, "sched_setattr", "process"),
        (315, "sched_getattr", "process"),
        (316, "renameat2", "file"),
        (317, "seccomp", "security"),
        (318, "getrandom", "crypto"),
        (319, "memfd_create", "memory"),
        (320, "kexec_file_load", "system"),
        (321, "bpf", "bpf"),
        (322, "execveat", "exec"),
        (323, "userfaultfd", "memory"),
        (324, "membarrier", "memory"),
        (325, "mlock2", "memory"),
        (326, "copy_file_range", "file"),
        (327, "preadv2", "file"),
        (328, "pwritev2", "file"),
        (329, "pkey_mprotect", "memory"),
        (330, "pkey_alloc", "memory"),
        (331, "pkey_free", "memory"),
        (332, "statx", "file"),
        (334, "rseq", "process"),
        (424, "pidfd_send_signal", "process"),
        (425, "io_uring_setup", "io_uring"),
        (426, "io_uring_enter", "io_uring"),
        (427, "io_uring_register", "io_uring"),
        (428, "open_tree", "fs"),
        (429, "move_mount", "fs"),
        (430, "fsopen", "fs"),
        (431, "fsconfig", "fs"),
        (432, "fsmount", "fs"),
        (433, "fspick", "fs"),
        (434, "pidfd_open", "process"),
        (435, "clone3", "process"),
        (436, "close_range", "file"),
        (437, "openat2", "file"),
        (438, "pidfd_getfd", "process"),
        (439, "faccessat2", "file"),
        (440, "process_madvise", "memory"),
        (441, "epoll_pwait2", "io"),
        (442, "mount_setattr", "fs"),
        (443, "quotactl_fd", "fs"),
        (444, "landlock_create_ruleset", "security"),
        (445, "landlock_add_rule", "security"),
        (446, "landlock_restrict_self", "security"),
        (447, "memfd_secret", "memory"),
        (448, "process_mrelease", "memory"),
        (449, "futex_waitv", "sync"),
        (450, "set_mempolicy_home_node", "memory"),
        (451, "cachestat", "file"),
        (452, "fchmodat2", "file"),
        (453, "map_shadow_stack", "memory"),
        (454, "futex_wake", "sync"),
        (455, "futex_wait", "sync"),
        (456, "futex_requeue", "sync"),
        (457, "statmount", "fs"),
        (458, "listmount", "fs"),
        (459, "lsm_get_self_attr", "security"),
        (460, "lsm_set_self_attr", "security"),
        (461, "lsm_list_modules", "security"),
        (462, "mseal", "memory"),
    ]
)

X86_SYSCALLS: dict[int, dict[str, Any]] = _build_table(
    [
        (1, "exit", "process"),
        (2, "fork", "process"),
        (3, "read", "file"),
        (4, "write", "file"),
        (5, "open", "file"),
        (6, "close", "file"),
        (7, "waitpid", "process"),
        (8, "creat", "file"),
        (9, "link", "file"),
        (10, "unlink", "file"),
        (11, "execve", "exec"),
        (12, "chdir", "file"),
        (13, "time", "time"),
        (14, "mknod", "file"),
        (15, "chmod", "file"),
        (19, "lseek", "file"),
        (20, "getpid", "process"),
        (21, "mount", "fs"),
        (23, "setuid", "cred"),
        (24, "getuid", "cred"),
        (26, "ptrace", "debug"),
        (27, "alarm", "time"),
        (29, "pause", "signal"),
        (33, "access", "file"),
        (36, "sync", "file"),
        (37, "kill", "signal"),
        (38, "rename", "file"),
        (39, "mkdir", "file"),
        (40, "rmdir", "file"),
        (41, "dup", "file"),
        (42, "pipe", "ipc"),
        (45, "brk", "memory"),
        (46, "setgid", "cred"),
        (47, "getgid", "cred"),
        (49, "geteuid", "cred"),
        (50, "getegid", "cred"),
        (52, "umount2", "fs"),
        (54, "ioctl", "file"),
        (55, "fcntl", "file"),
        (57, "setpgid", "process"),
        (60, "umask", "process"),
        (61, "chroot", "fs"),
        (63, "dup2", "file"),
        (64, "getppid", "process"),
        (65, "getpgrp", "process"),
        (66, "setsid", "process"),
        (74, "sethostname", "system"),
        (75, "setrlimit", "process"),
        (77, "getrusage", "process"),
        (78, "gettimeofday", "time"),
        (83, "symlink", "file"),
        (85, "readlink", "file"),
        (88, "reboot", "system"),
        (90, "mmap", "memory"),
        (91, "munmap", "memory"),
        (92, "truncate", "file"),
        (93, "ftruncate", "file"),
        (94, "fchmod", "file"),
        (95, "fchown", "file"),
        (99, "statfs", "file"),
        (100, "fstatfs", "file"),
        (101, "ioperm", "system"),
        (102, "socketcall", "network"),
        (103, "syslog", "system"),
        (106, "stat", "file"),
        (107, "lstat", "file"),
        (108, "fstat", "file"),
        (110, "iopl", "system"),
        (114, "wait4", "process"),
        (116, "sysinfo", "system"),
        (117, "ipc", "ipc"),
        (118, "fsync", "file"),
        (119, "sigreturn", "signal"),
        (120, "clone", "process"),
        (122, "uname", "system"),
        (125, "mprotect", "memory"),
        (128, "init_module", "module"),
        (129, "delete_module", "module"),
        (133, "fchdir", "file"),
        (136, "personality", "process"),
        (140, "_llseek", "file"),
        (141, "getdents", "file"),
        (142, "_newselect", "io"),
        (143, "flock", "file"),
        (144, "msync", "memory"),
        (145, "readv", "file"),
        (146, "writev", "file"),
        (148, "fdatasync", "file"),
        (150, "mlock", "memory"),
        (151, "munlock", "memory"),
        (158, "sched_yield", "process"),
        (162, "nanosleep", "time"),
        (163, "mremap", "memory"),
        (168, "poll", "io"),
        (172, "prctl", "process"),
        (173, "rt_sigreturn", "signal"),
        (174, "rt_sigaction", "signal"),
        (175, "rt_sigprocmask", "signal"),
        (180, "pread64", "file"),
        (181, "pwrite64", "file"),
        (183, "getcwd", "file"),
        (184, "capget", "security"),
        (185, "capset", "security"),
        (187, "sendfile", "file"),
        (190, "vfork", "process"),
        (192, "mmap2", "memory"),
        (195, "stat64", "file"),
        (196, "lstat64", "file"),
        (197, "fstat64", "file"),
        (199, "getuid32", "cred"),
        (200, "getgid32", "cred"),
        (201, "geteuid32", "cred"),
        (202, "getegid32", "cred"),
        (213, "setuid32", "cred"),
        (214, "setgid32", "cred"),
        (217, "pivot_root", "fs"),
        (219, "madvise", "memory"),
        (220, "getdents64", "file"),
        (221, "fcntl64", "file"),
        (224, "gettid", "process"),
        (238, "tkill", "signal"),
        (240, "futex", "sync"),
        (243, "set_thread_area", "process"),
        (252, "exit_group", "process"),
        (254, "epoll_create", "io"),
        (255, "epoll_ctl", "io"),
        (256, "epoll_wait", "io"),
        (258, "set_tid_address", "process"),
        (265, "clock_gettime", "time"),
        (270, "tgkill", "signal"),
        (283, "kexec_load", "system"),
        (284, "waitid", "process"),
        (286, "add_key", "security"),
        (288, "keyctl", "security"),
        (291, "inotify_init", "file"),
        (292, "inotify_add_watch", "file"),
        (295, "openat", "file"),
        (296, "mkdirat", "file"),
        (297, "mknodat", "file"),
        (298, "fchownat", "file"),
        (300, "fstatat64", "file"),
        (301, "unlinkat", "file"),
        (302, "renameat", "file"),
        (303, "linkat", "file"),
        (304, "symlinkat", "file"),
        (305, "readlinkat", "file"),
        (306, "fchmodat", "file"),
        (307, "faccessat", "file"),
        (308, "pselect6", "io"),
        (309, "ppoll", "io"),
        (310, "unshare", "namespace"),
        (313, "splice", "io"),
        (319, "epoll_pwait", "io"),
        (320, "utimensat", "file"),
        (324, "fallocate", "file"),
        (327, "signalfd4", "signal"),
        (328, "eventfd2", "ipc"),
        (329, "epoll_create1", "io"),
        (330, "dup3", "file"),
        (331, "pipe2", "ipc"),
        (332, "inotify_init1", "file"),
        (336, "perf_event_open", "debug"),
        (338, "fanotify_init", "security"),
        (340, "prlimit64", "process"),
        (346, "setns", "namespace"),
        (347, "process_vm_readv", "memory"),
        (348, "process_vm_writev", "memory"),
        (350, "finit_module", "module"),
        (353, "renameat2", "file"),
        (354, "seccomp", "security"),
        (355, "getrandom", "crypto"),
        (356, "memfd_create", "memory"),
        (357, "bpf", "bpf"),
        (358, "execveat", "exec"),
        (359, "socket", "network"),
        (360, "socketpair", "network"),
        (361, "bind", "network"),
        (362, "connect", "network"),
        (363, "listen", "network"),
        (364, "accept4", "network"),
        (365, "getsockopt", "network"),
        (366, "setsockopt", "network"),
        (367, "getsockname", "network"),
        (368, "getpeername", "network"),
        (369, "sendto", "network"),
        (370, "sendmsg", "network"),
        (371, "recvfrom", "network"),
        (372, "recvmsg", "network"),
        (373, "shutdown", "network"),
        (374, "userfaultfd", "memory"),
        (375, "membarrier", "memory"),
        (376, "mlock2", "memory"),
        (377, "copy_file_range", "file"),
        (383, "statx", "file"),
        (386, "rseq", "process"),
        (424, "pidfd_send_signal", "process"),
        (425, "io_uring_setup", "io_uring"),
        (426, "io_uring_enter", "io_uring"),
        (427, "io_uring_register", "io_uring"),
        (428, "open_tree", "fs"),
        (429, "move_mount", "fs"),
        (430, "fsopen", "fs"),
        (431, "fsconfig", "fs"),
        (432, "fsmount", "fs"),
        (433, "fspick", "fs"),
        (434, "pidfd_open", "process"),
        (435, "clone3", "process"),
        (436, "close_range", "file"),
        (437, "openat2", "file"),
        (438, "pidfd_getfd", "process"),
        (439, "faccessat2", "file"),
        (440, "process_madvise", "memory"),
        (441, "epoll_pwait2", "io"),
        (442, "mount_setattr", "fs"),
        (443, "quotactl_fd", "fs"),
        (444, "landlock_create_ruleset", "security"),
        (445, "landlock_add_rule", "security"),
        (446, "landlock_restrict_self", "security"),
        (447, "memfd_secret", "memory"),
        (448, "process_mrelease", "memory"),
        (449, "futex_waitv", "sync"),
        (450, "set_mempolicy_home_node", "memory"),
        (451, "cachestat", "file"),
        (452, "fchmodat2", "file"),
        (454, "futex_wake", "sync"),
        (455, "futex_wait", "sync"),
        (456, "futex_requeue", "sync"),
        (457, "statmount", "fs"),
        (458, "listmount", "fs"),
        (459, "lsm_get_self_attr", "security"),
        (460, "lsm_set_self_attr", "security"),
        (461, "lsm_list_modules", "security"),
        (462, "mseal", "memory"),
    ]
)

AARCH64_SYSCALLS: dict[int, dict[str, Any]] = _build_table(
    [
        (5, "setxattr", "file"),
        (8, "getxattr", "file"),
        (11, "listxattr", "file"),
        (14, "removexattr", "file"),
        (17, "getcwd", "file"),
        (19, "eventfd2", "ipc"),
        (20, "epoll_create1", "io"),
        (21, "epoll_ctl", "io"),
        (22, "epoll_pwait", "io"),
        (23, "dup", "file"),
        (24, "dup3", "file"),
        (25, "fcntl", "file"),
        (26, "inotify_init1", "file"),
        (27, "inotify_add_watch", "file"),
        (28, "inotify_rm_watch", "file"),
        (29, "ioctl", "file"),
        (32, "flock", "file"),
        (33, "mknodat", "file"),
        (34, "mkdirat", "file"),
        (35, "unlinkat", "file"),
        (36, "symlinkat", "file"),
        (37, "linkat", "file"),
        (38, "renameat", "file"),
        (39, "umount2", "fs"),
        (40, "mount", "fs"),
        (41, "pivot_root", "fs"),
        (43, "statfs", "file"),
        (44, "fstatfs", "file"),
        (45, "truncate", "file"),
        (46, "ftruncate", "file"),
        (47, "fallocate", "file"),
        (48, "faccessat", "file"),
        (49, "chdir", "file"),
        (50, "fchdir", "file"),
        (51, "chroot", "fs"),
        (52, "fchmod", "file"),
        (53, "fchmodat", "file"),
        (54, "fchownat", "file"),
        (55, "fchown", "file"),
        (56, "openat", "file"),
        (57, "close", "file"),
        (59, "pipe2", "ipc"),
        (61, "getdents64", "file"),
        (62, "lseek", "file"),
        (63, "read", "file"),
        (64, "write", "file"),
        (65, "readv", "file"),
        (66, "writev", "file"),
        (67, "pread64", "file"),
        (68, "pwrite64", "file"),
        (69, "preadv", "file"),
        (70, "pwritev", "file"),
        (71, "sendfile", "file"),
        (72, "pselect6", "io"),
        (73, "ppoll", "io"),
        (74, "signalfd4", "signal"),
        (75, "vmsplice", "io"),
        (76, "splice", "io"),
        (77, "tee", "io"),
        (78, "readlinkat", "file"),
        (79, "newfstatat", "file"),
        (80, "fstat", "file"),
        (81, "sync", "file"),
        (82, "fsync", "file"),
        (83, "fdatasync", "file"),
        (85, "timerfd_create", "time"),
        (86, "timerfd_settime", "time"),
        (87, "timerfd_gettime", "time"),
        (88, "utimensat", "file"),
        (90, "capget", "security"),
        (91, "capset", "security"),
        (92, "personality", "process"),
        (93, "exit", "process"),
        (94, "exit_group", "process"),
        (95, "waitid", "process"),
        (96, "set_tid_address", "process"),
        (97, "unshare", "namespace"),
        (98, "futex", "sync"),
        (99, "set_robust_list", "sync"),
        (100, "get_robust_list", "sync"),
        (101, "nanosleep", "time"),
        (104, "kexec_load", "system"),
        (105, "init_module", "module"),
        (106, "delete_module", "module"),
        (113, "clock_gettime", "time"),
        (114, "clock_getres", "time"),
        (115, "clock_nanosleep", "time"),
        (116, "syslog", "system"),
        (117, "ptrace", "debug"),
        (122, "sched_setaffinity", "process"),
        (123, "sched_getaffinity", "process"),
        (124, "sched_yield", "process"),
        (129, "kill", "signal"),
        (130, "tkill", "signal"),
        (131, "tgkill", "signal"),
        (132, "sigaltstack", "signal"),
        (134, "rt_sigaction", "signal"),
        (135, "rt_sigprocmask", "signal"),
        (139, "rt_sigreturn", "signal"),
        (142, "reboot", "system"),
        (144, "setgid", "cred"),
        (146, "setuid", "cred"),
        (147, "setresuid", "cred"),
        (148, "getresuid", "cred"),
        (149, "setresgid", "cred"),
        (150, "getresgid", "cred"),
        (154, "setpgid", "process"),
        (155, "getpgid", "process"),
        (156, "getsid", "process"),
        (157, "setsid", "process"),
        (158, "getgroups", "cred"),
        (159, "setgroups", "cred"),
        (160, "uname", "system"),
        (161, "sethostname", "system"),
        (162, "setdomainname", "system"),
        (163, "getrlimit", "process"),
        (164, "setrlimit", "process"),
        (165, "getrusage", "process"),
        (166, "umask", "process"),
        (167, "prctl", "process"),
        (168, "getcpu", "process"),
        (169, "gettimeofday", "time"),
        (172, "getpid", "process"),
        (173, "getppid", "process"),
        (174, "getuid", "cred"),
        (175, "geteuid", "cred"),
        (176, "getgid", "cred"),
        (177, "getegid", "cred"),
        (178, "gettid", "process"),
        (179, "sysinfo", "system"),
        (194, "shmget", "ipc"),
        (195, "shmctl", "ipc"),
        (196, "shmat", "ipc"),
        (197, "shmdt", "ipc"),
        (198, "socket", "network"),
        (199, "socketpair", "network"),
        (200, "bind", "network"),
        (201, "listen", "network"),
        (202, "accept", "network"),
        (203, "connect", "network"),
        (204, "getsockname", "network"),
        (205, "getpeername", "network"),
        (206, "sendto", "network"),
        (207, "recvfrom", "network"),
        (208, "setsockopt", "network"),
        (209, "getsockopt", "network"),
        (210, "shutdown", "network"),
        (211, "sendmsg", "network"),
        (212, "recvmsg", "network"),
        (214, "brk", "memory"),
        (215, "munmap", "memory"),
        (216, "mremap", "memory"),
        (217, "add_key", "security"),
        (218, "request_key", "security"),
        (219, "keyctl", "security"),
        (220, "clone", "process"),
        (221, "execve", "exec"),
        (222, "mmap", "memory"),
        (223, "fadvise64", "file"),
        (226, "mprotect", "memory"),
        (227, "msync", "memory"),
        (228, "mlock", "memory"),
        (229, "munlock", "memory"),
        (230, "mlockall", "memory"),
        (231, "munlockall", "memory"),
        (232, "mincore", "memory"),
        (233, "madvise", "memory"),
        (241, "perf_event_open", "debug"),
        (242, "accept4", "network"),
        (243, "recvmmsg", "network"),
        (260, "wait4", "process"),
        (261, "prlimit64", "process"),
        (262, "fanotify_init", "security"),
        (263, "fanotify_mark", "security"),
        (267, "syncfs", "file"),
        (268, "setns", "namespace"),
        (269, "sendmmsg", "network"),
        (270, "process_vm_readv", "memory"),
        (271, "process_vm_writev", "memory"),
        (272, "kcmp", "process"),
        (273, "finit_module", "module"),
        (274, "sched_setattr", "process"),
        (275, "sched_getattr", "process"),
        (276, "renameat2", "file"),
        (277, "seccomp", "security"),
        (278, "getrandom", "crypto"),
        (279, "memfd_create", "memory"),
        (280, "bpf", "bpf"),
        (281, "execveat", "exec"),
        (282, "userfaultfd", "memory"),
        (283, "membarrier", "memory"),
        (284, "mlock2", "memory"),
        (285, "copy_file_range", "file"),
        (286, "preadv2", "file"),
        (287, "pwritev2", "file"),
        (288, "pkey_mprotect", "memory"),
        (289, "pkey_alloc", "memory"),
        (290, "pkey_free", "memory"),
        (291, "statx", "file"),
        (293, "rseq", "process"),
        (294, "kexec_file_load", "system"),
        (424, "pidfd_send_signal", "process"),
        (425, "io_uring_setup", "io_uring"),
        (426, "io_uring_enter", "io_uring"),
        (427, "io_uring_register", "io_uring"),
        (428, "open_tree", "fs"),
        (429, "move_mount", "fs"),
        (430, "fsopen", "fs"),
        (431, "fsconfig", "fs"),
        (432, "fsmount", "fs"),
        (433, "fspick", "fs"),
        (434, "pidfd_open", "process"),
        (435, "clone3", "process"),
        (436, "close_range", "file"),
        (437, "openat2", "file"),
        (438, "pidfd_getfd", "process"),
        (439, "faccessat2", "file"),
        (440, "process_madvise", "memory"),
        (441, "epoll_pwait2", "io"),
        (442, "mount_setattr", "fs"),
        (443, "quotactl_fd", "fs"),
        (444, "landlock_create_ruleset", "security"),
        (445, "landlock_add_rule", "security"),
        (446, "landlock_restrict_self", "security"),
        (447, "memfd_secret", "memory"),
        (448, "process_mrelease", "memory"),
        (449, "futex_waitv", "sync"),
        (450, "set_mempolicy_home_node", "memory"),
        (451, "cachestat", "file"),
        (452, "fchmodat2", "file"),
        (454, "futex_wake", "sync"),
        (455, "futex_wait", "sync"),
        (456, "futex_requeue", "sync"),
        (457, "statmount", "fs"),
        (458, "listmount", "fs"),
        (459, "lsm_get_self_attr", "security"),
        (460, "lsm_set_self_attr", "security"),
        (461, "lsm_list_modules", "security"),
        (462, "mseal", "memory"),
    ]
)

ARM_SYSCALLS: dict[int, dict[str, Any]] = _build_table(
    [
        (1, "exit", "process"),
        (2, "fork", "process"),
        (3, "read", "file"),
        (4, "write", "file"),
        (5, "open", "file"),
        (6, "close", "file"),
        (8, "creat", "file"),
        (9, "link", "file"),
        (10, "unlink", "file"),
        (11, "execve", "exec"),
        (12, "chdir", "file"),
        (14, "mknod", "file"),
        (15, "chmod", "file"),
        (19, "lseek", "file"),
        (20, "getpid", "process"),
        (21, "mount", "fs"),
        (23, "setuid", "cred"),
        (24, "getuid", "cred"),
        (26, "ptrace", "debug"),
        (29, "pause", "signal"),
        (33, "access", "file"),
        (36, "sync", "file"),
        (37, "kill", "signal"),
        (38, "rename", "file"),
        (39, "mkdir", "file"),
        (40, "rmdir", "file"),
        (41, "dup", "file"),
        (42, "pipe", "ipc"),
        (45, "brk", "memory"),
        (46, "setgid", "cred"),
        (47, "getgid", "cred"),
        (49, "geteuid", "cred"),
        (50, "getegid", "cred"),
        (52, "umount2", "fs"),
        (54, "ioctl", "file"),
        (55, "fcntl", "file"),
        (57, "setpgid", "process"),
        (60, "umask", "process"),
        (61, "chroot", "fs"),
        (63, "dup2", "file"),
        (64, "getppid", "process"),
        (65, "getpgrp", "process"),
        (66, "setsid", "process"),
        (74, "sethostname", "system"),
        (75, "setrlimit", "process"),
        (77, "getrusage", "process"),
        (78, "gettimeofday", "time"),
        (83, "symlink", "file"),
        (85, "readlink", "file"),
        (88, "reboot", "system"),
        (91, "munmap", "memory"),
        (92, "truncate", "file"),
        (93, "ftruncate", "file"),
        (94, "fchmod", "file"),
        (95, "fchown", "file"),
        (99, "statfs", "file"),
        (100, "fstatfs", "file"),
        (103, "syslog", "system"),
        (106, "stat", "file"),
        (107, "lstat", "file"),
        (108, "fstat", "file"),
        (114, "wait4", "process"),
        (116, "sysinfo", "system"),
        (118, "fsync", "file"),
        (119, "sigreturn", "signal"),
        (120, "clone", "process"),
        (122, "uname", "system"),
        (125, "mprotect", "memory"),
        (128, "init_module", "module"),
        (129, "delete_module", "module"),
        (133, "fchdir", "file"),
        (136, "personality", "process"),
        (140, "_llseek", "file"),
        (141, "getdents", "file"),
        (142, "_newselect", "io"),
        (143, "flock", "file"),
        (144, "msync", "memory"),
        (145, "readv", "file"),
        (146, "writev", "file"),
        (148, "fdatasync", "file"),
        (150, "mlock", "memory"),
        (151, "munlock", "memory"),
        (158, "sched_yield", "process"),
        (162, "nanosleep", "time"),
        (163, "mremap", "memory"),
        (168, "poll", "io"),
        (172, "prctl", "process"),
        (173, "rt_sigreturn", "signal"),
        (174, "rt_sigaction", "signal"),
        (175, "rt_sigprocmask", "signal"),
        (180, "pread64", "file"),
        (181, "pwrite64", "file"),
        (183, "getcwd", "file"),
        (184, "capget", "security"),
        (185, "capset", "security"),
        (187, "sendfile", "file"),
        (190, "vfork", "process"),
        (192, "mmap2", "memory"),
        (195, "stat64", "file"),
        (196, "lstat64", "file"),
        (197, "fstat64", "file"),
        (199, "getuid32", "cred"),
        (200, "getgid32", "cred"),
        (201, "geteuid32", "cred"),
        (202, "getegid32", "cred"),
        (213, "setuid32", "cred"),
        (214, "setgid32", "cred"),
        (217, "getdents64", "file"),
        (218, "pivot_root", "fs"),
        (220, "madvise", "memory"),
        (221, "fcntl64", "file"),
        (224, "gettid", "process"),
        (238, "tkill", "signal"),
        (240, "futex", "sync"),
        (248, "exit_group", "process"),
        (250, "epoll_create", "io"),
        (251, "epoll_ctl", "io"),
        (252, "epoll_wait", "io"),
        (256, "set_tid_address", "process"),
        (263, "clock_gettime", "time"),
        (268, "tgkill", "signal"),
        (281, "socket", "network"),
        (282, "bind", "network"),
        (283, "connect", "network"),
        (284, "listen", "network"),
        (285, "accept", "network"),
        (286, "getsockname", "network"),
        (287, "getpeername", "network"),
        (288, "socketpair", "network"),
        (289, "send", "network"),
        (290, "sendto", "network"),
        (291, "recv", "network"),
        (292, "recvfrom", "network"),
        (293, "shutdown", "network"),
        (294, "setsockopt", "network"),
        (295, "getsockopt", "network"),
        (296, "sendmsg", "network"),
        (297, "recvmsg", "network"),
        (309, "add_key", "security"),
        (311, "keyctl", "security"),
        (316, "inotify_init", "file"),
        (317, "inotify_add_watch", "file"),
        (322, "openat", "file"),
        (323, "mkdirat", "file"),
        (324, "mknodat", "file"),
        (325, "fchownat", "file"),
        (327, "fstatat64", "file"),
        (328, "unlinkat", "file"),
        (329, "renameat", "file"),
        (330, "linkat", "file"),
        (331, "symlinkat", "file"),
        (332, "readlinkat", "file"),
        (333, "fchmodat", "file"),
        (334, "faccessat", "file"),
        (335, "pselect6", "io"),
        (336, "ppoll", "io"),
        (337, "unshare", "namespace"),
        (340, "splice", "io"),
        (346, "epoll_pwait", "io"),
        (348, "utimensat", "file"),
        (352, "fallocate", "file"),
        (355, "signalfd4", "signal"),
        (356, "eventfd2", "ipc"),
        (357, "epoll_create1", "io"),
        (358, "dup3", "file"),
        (359, "pipe2", "ipc"),
        (360, "inotify_init1", "file"),
        (364, "perf_event_open", "debug"),
        (366, "accept4", "network"),
        (367, "fanotify_init", "security"),
        (369, "prlimit64", "process"),
        (375, "setns", "namespace"),
        (376, "process_vm_readv", "memory"),
        (377, "process_vm_writev", "memory"),
        (379, "finit_module", "module"),
        (382, "renameat2", "file"),
        (383, "seccomp", "security"),
        (384, "getrandom", "crypto"),
        (385, "memfd_create", "memory"),
        (386, "bpf", "bpf"),
        (387, "execveat", "exec"),
        (388, "userfaultfd", "memory"),
        (389, "membarrier", "memory"),
        (390, "mlock2", "memory"),
        (391, "copy_file_range", "file"),
        (397, "statx", "file"),
        (398, "rseq", "process"),
        (424, "pidfd_send_signal", "process"),
        (425, "io_uring_setup", "io_uring"),
        (426, "io_uring_enter", "io_uring"),
        (427, "io_uring_register", "io_uring"),
        (428, "open_tree", "fs"),
        (429, "move_mount", "fs"),
        (430, "fsopen", "fs"),
        (431, "fsconfig", "fs"),
        (432, "fsmount", "fs"),
        (433, "fspick", "fs"),
        (434, "pidfd_open", "process"),
        (435, "clone3", "process"),
        (436, "close_range", "file"),
        (437, "openat2", "file"),
        (438, "pidfd_getfd", "process"),
        (439, "faccessat2", "file"),
        (440, "process_madvise", "memory"),
        (441, "epoll_pwait2", "io"),
        (442, "mount_setattr", "fs"),
        (443, "quotactl_fd", "fs"),
        (444, "landlock_create_ruleset", "security"),
        (445, "landlock_add_rule", "security"),
        (446, "landlock_restrict_self", "security"),
        (448, "process_mrelease", "memory"),
        (449, "futex_waitv", "sync"),
        (450, "set_mempolicy_home_node", "memory"),
        (451, "cachestat", "file"),
        (452, "fchmodat2", "file"),
        (454, "futex_wake", "sync"),
        (455, "futex_wait", "sync"),
        (456, "futex_requeue", "sync"),
        (457, "statmount", "fs"),
        (458, "listmount", "fs"),
        (459, "lsm_get_self_attr", "security"),
        (460, "lsm_set_self_attr", "security"),
        (461, "lsm_list_modules", "security"),
        (462, "mseal", "memory"),
    ]
)

SYSCALL_TABLES: dict[str, dict[int, dict[str, Any]]] = {
    "x86_64": X86_64_SYSCALLS,
    "x86": X86_SYSCALLS,
    "aarch64": AARCH64_SYSCALLS,
    "arm": ARM_SYSCALLS,
}

# Architecture specifications: primary registers for SymbolicPropogator and aliases for scan.
_ARCH_SPECS: dict[str, dict[str, Any]] = {
    "x86_64": {
        "direct_regs": ("RAX", "EAX"),
        "direct_aliases": frozenset({"rax", "eax", "ax", "al"}),
        "wrapper_regs": ("RDI", "EDI"),
        "wrapper_aliases": frozenset({"rdi", "edi", "di", "dil"}),
        "call_mnemonics": frozenset({"call"}),
    },
    "x86": {
        "direct_regs": ("EAX",),
        "direct_aliases": frozenset({"eax", "ax", "al"}),
        "wrapper_regs": (),
        "wrapper_aliases": frozenset(),
        "call_mnemonics": frozenset({"call"}),
    },
    "aarch64": {
        "direct_regs": ("x8", "w8"),
        "direct_aliases": frozenset({"x8", "w8"}),
        "wrapper_regs": ("x0", "w0"),
        "wrapper_aliases": frozenset({"x0", "w0"}),
        "call_mnemonics": frozenset({"bl", "blr"}),
    },
    "arm": {
        "direct_regs": ("r7",),
        "direct_aliases": frozenset({"r7"}),
        "wrapper_regs": ("r0",),
        "wrapper_aliases": frozenset({"r0"}),
        "call_mnemonics": frozenset({"bl", "blx"}),
    },
}

_ZERO_REGISTERS = frozenset({"xzr", "wzr"})

# Control-flow mnemonics that terminate the backward in-block scan.
_BARRIER_MNEMONICS = frozenset(
    {
        "call",
        "ret",
        "retn",
        "jmp",
        "jo",
        "jno",
        "jb",
        "jnae",
        "jc",
        "jnb",
        "jae",
        "jnc",
        "jz",
        "je",
        "jnz",
        "jne",
        "jbe",
        "jna",
        "jnbe",
        "ja",
        "js",
        "jns",
        "jp",
        "jpe",
        "jnp",
        "jpo",
        "jl",
        "jnge",
        "jnl",
        "jge",
        "jle",
        "jng",
        "jnle",
        "jg",
        "bl",
        "blr",
        "blx",
        "br",
        "bx",
        "b",
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
        "syscall",
        "svc",
        "int",
    }
)

_IMM_RE = re.compile(r"^#?(0x[0-9a-fA-F]+|-?\d+)$")
_REG_TOKEN_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9]{0,5}$")


def detect_arch(program: Any) -> str:
    """Detect Linux syscall architecture from Ghidra's program.getLanguageID()."""
    lang_fn = getattr(program, "getLanguageID", None)
    if not callable(lang_fn):
        return "unknown"
    raw = str(lang_fn()).lower()
    if "aarch64" in raw or "arm64" in raw:
        return "aarch64"
    if raw.startswith("arm:") or raw == "arm" or "arm:" in raw:
        return "arm"
    if "x86" in raw or "amd64" in raw or "i386" in raw:
        if ":64" in raw or "x86_64" in raw or "x86-64" in raw or "amd64" in raw:
            return "x86_64"
        if ":32" in raw or "i386" in raw or "x86" in raw:
            return "x86"
    return "unknown"


def lookup_syscall(arch: str, number: int) -> dict[str, Any] | None:
    """Look up syscall metadata `{number, name, category}` for `(arch, number)`."""
    table = SYSCALL_TABLES.get(arch)
    if table is None:
        return None
    entry = table.get(number)
    return dict(entry) if entry is not None else None


def _parse_immediate(token: str) -> int | None:
    text = token.strip()
    match = _IMM_RE.match(text)
    if not match:
        return None
    raw = match.group(1)
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
    except ValueError:
        return None


def _get_mnemonic(instr: Any) -> str:
    fn = getattr(instr, "getMnemonicString", None)
    if callable(fn):
        return str(fn()).strip().lower()
    text = str(instr).strip()
    return text.split(None, 1)[0].lower() if text else ""


def _get_operands(instr: Any) -> list[str]:
    num_fn = getattr(instr, "getNumOperands", None)
    rep_fn = getattr(instr, "getDefaultOperandRepresentation", None)
    if callable(num_fn) and callable(rep_fn):
        try:
            count = int(num_fn())
            return [str(rep_fn(i)).strip() for i in range(count)]
        except Exception:  # noqa: BLE001
            pass
    text = str(instr).strip()
    parts = text.split(None, 1)
    if len(parts) < 2:
        return []
    return [part.strip() for part in parts[1].split(",") if part.strip()]


def _is_direct_syscall_instruction(arch: str, instr: Any) -> bool:
    mnemonic = _get_mnemonic(instr)
    if arch == "x86_64":
        return mnemonic == "syscall"
    if arch == "x86":
        if mnemonic != "int":
            return False
        ops = _get_operands(instr)
        if not ops:
            return False
        imm = _parse_immediate(ops[0])
        return imm == 0x80
    if arch in ("aarch64", "arm"):
        if mnemonic != "svc":
            return False
        ops = _get_operands(instr)
        if not ops:
            return False
        imm = _parse_immediate(ops[0])
        return imm == 0
    return False


def _normalize_symbol_name(name: str) -> str:
    cleaned = name.strip()
    if "::" in cleaned:
        cleaned = cleaned.rsplit("::", 1)[-1]
    if "@" in cleaned:
        cleaned = cleaned.split("@", 1)[0]
    return cleaned.lower()


def _is_wrapper_call_instruction(program: Any, arch: str, instr: Any) -> bool:
    spec = _ARCH_SPECS.get(arch)
    if spec is None:
        return False
    mnemonic = _get_mnemonic(instr)
    if mnemonic not in spec["call_mnemonics"]:
        return False

    fm_fn = getattr(program, "getFunctionManager", None)
    fm = fm_fn() if callable(fm_fn) else None
    st_fn = getattr(program, "getSymbolTable", None)
    st = st_fn() if callable(st_fn) else None

    flows_fn = getattr(instr, "getFlows", None)
    if callable(flows_fn):
        try:
            flows = flows_fn() or ()
            for target in flows:
                if fm is not None:
                    fn = fm.getFunctionAt(target)
                    if fn is not None and _normalize_symbol_name(str(fn.getName())) in _SYSCALL_WRAPPER_NAMES:
                        return True
                if st is not None:
                    sym = st.getPrimarySymbol(target)
                    if sym is not None and _normalize_symbol_name(str(sym.getName())) in _SYSCALL_WRAPPER_NAMES:
                        return True
        except Exception:  # noqa: BLE001
            pass

    # Fallback: check operand text directly (handles external/mock call representations).
    for op in _get_operands(instr):
        if _normalize_symbol_name(op) in _SYSCALL_WRAPPER_NAMES:
            return True
    return False


def _function_at_instruction(program: Any, instr: Any) -> Any | None:
    fm_fn = getattr(program, "getFunctionManager", None)
    if not callable(fm_fn):
        return None
    fm = fm_fn()
    if fm is None:
        return None
    addr = instr.getAddress()
    containing = getattr(fm, "getFunctionContaining", None)
    if callable(containing):
        try:
            fn = containing(addr)
            if fn is not None:
                return fn
        except Exception:  # noqa: BLE001
            pass
    at_fn = getattr(fm, "getFunctionAt", None)
    if callable(at_fn):
        try:
            return at_fn(addr)
        except Exception:  # noqa: BLE001
            pass
    return None


def _is_jvm_active() -> bool:
    jpype = sys.modules.get("jpype")
    if jpype is None:
        try:
            import jpype as _jpype  # type: ignore[import-not-found]

            jpype = _jpype
        except Exception:  # noqa: BLE001
            return False
    try:
        return bool(jpype.isJVMStarted())
    except Exception:  # noqa: BLE001
        return False


def _resolve_via_symbolic_propagator(
    program: Any,
    func: Any,
    instr: Any,
    reg_names: tuple[str, ...],
    cache: dict[str, Any],
) -> int | None:
    """Resolve syscall register constant via Ghidra SymbolicPropogator when JVM is active."""
    if not reg_names or func is None or not _is_jvm_active():
        return None
    try:
        from ghidra.program.util import (  # type: ignore[import-not-found]
            ContextEvaluatorAdapter,
            SymbolicPropogator,
        )
        from ghidra.util.task import TaskMonitor  # type: ignore[import-not-found]

        entry = func.getEntryPoint()
        cache_key = str(entry)
        sym_eval = cache.get(cache_key)
        if sym_eval is None:
            sym_eval = SymbolicPropogator(program)
            evaluator = ContextEvaluatorAdapter()
            sym_eval.flowConstants(entry, func.getBody(), evaluator, True, TaskMonitor.DUMMY)
            cache[cache_key] = sym_eval

        addr = instr.getAddress()
        for reg_name in reg_names:
            reg = program.getRegister(reg_name)
            if reg is None:
                continue
            val = sym_eval.getRegisterValue(addr, reg)
            if val is not None and not val.isRegisterRelativeValue():
                return int(val.getValue())
    except Exception:  # noqa: BLE001
        return None
    return None


def _is_control_flow_barrier(instr: Any) -> bool:
    flow_fn = getattr(instr, "getFlowType", None)
    if callable(flow_fn):
        try:
            flow = flow_fn()
            if flow is not None:
                for pred in ("isCall", "isJump", "isTerminal", "isConditional"):
                    fn = getattr(flow, pred, None)
                    if callable(fn) and fn():
                        return True
        except Exception:  # noqa: BLE001
            pass
    mnemonic = _get_mnemonic(instr)
    if mnemonic in _BARRIER_MNEMONICS:
        return True
    if mnemonic.startswith("b."):
        return True
    return False


def _same_function(program: Any, func: Any | None, instr: Any) -> bool:
    if func is None:
        return True
    other = _function_at_instruction(program, instr)
    if other is None:
        return True
    try:
        return str(other.getEntryPoint()) == str(func.getEntryPoint())
    except Exception:  # noqa: BLE001
        return str(other.getName()) == str(func.getName())


def _reg_aliases_for_token(token: str) -> frozenset[str]:
    low = token.strip().lower()
    groups = (
        frozenset({"rax", "eax", "ax", "al"}),
        frozenset({"rbx", "ebx", "bx", "bl"}),
        frozenset({"rcx", "ecx", "cx", "cl"}),
        frozenset({"rdx", "edx", "dx", "dl"}),
        frozenset({"rsi", "esi", "si", "sil"}),
        frozenset({"rdi", "edi", "di", "dil"}),
        frozenset({"r8", "r8d", "r8w", "r8b"}),
        frozenset({"r9", "r9d", "r9w", "r9b"}),
        frozenset({"r10", "r10d", "r10w", "r10b"}),
        frozenset({"r11", "r11d", "r11w", "r11b"}),
    )
    for grp in groups:
        if low in grp:
            return grp
    if len(low) >= 2 and low[0] in ("x", "w") and low[1:].isdigit():
        num = low[1:]
        return frozenset({f"x{num}", f"w{num}"})
    return frozenset({low})


def _resolve_via_backward_scan(
    program: Any,
    func: Any | None,
    instr: Any,
    arch: str,
    target_aliases: frozenset[str],
    via_wrapper: bool,
) -> int | None:
    """Bounded backward in-block scan (up to 16 instructions) for constant syscall number."""
    get_prev = getattr(instr, "getPrevious", None)
    if not callable(get_prev):
        return None

    # 32-bit x86 syscall() wrapper passes the syscall number on the stack (cdecl).
    if arch == "x86" and via_wrapper:
        curr = get_prev()
        for _ in range(_MAX_BACKWARD_STEPS):
            if curr is None or not _same_function(program, func, curr):
                return None
            if _is_control_flow_barrier(curr):
                return None
            mnem = _get_mnemonic(curr)
            ops = _get_operands(curr)
            if mnem == "push" and len(ops) == 1:
                imm = _parse_immediate(ops[0])
                if imm is not None:
                    return imm
                if _REG_TOKEN_RE.match(ops[0]):
                    target_aliases = _reg_aliases_for_token(ops[0])
                    instr = curr
                    break
                return None
            curr = curr.getPrevious()
        else:
            return None

    if not target_aliases:
        return None

    watched = set(target_aliases)
    curr = instr.getPrevious()
    for _ in range(_MAX_BACKWARD_STEPS):
        if curr is None or not _same_function(program, func, curr):
            return None
        if _is_control_flow_barrier(curr):
            return None

        mnem = _get_mnemonic(curr)
        ops = _get_operands(curr)
        if ops:
            dst = ops[0].strip().lower()
            if dst in watched:
                # Zeroing idioms: xor eax, eax / sub eax, eax / eor x8, x8, x8
                if mnem in ("xor", "sub", "eor"):
                    if len(ops) == 2 and ops[1].strip().lower() == dst:
                        return 0
                    if (
                        len(ops) == 3
                        and ops[1].strip().lower() == ops[2].strip().lower()
                    ):
                        return 0
                    return None

                # Direct constant moves: mov / movz / movw / movs
                if mnem in ("mov", "movz", "movw", "movs") and len(ops) >= 2:
                    src = ops[1].strip()
                    imm = _parse_immediate(src)
                    if imm is not None:
                        return imm
                    src_low = src.lower()
                    if src_low in _ZERO_REGISTERS:
                        return 0
                    if _REG_TOKEN_RE.match(src_low):
                        watched = set(_reg_aliases_for_token(src_low))
                        curr = curr.getPrevious()
                        continue
                    # Memory load or complex expression -> dynamically determined.
                    return None

                # AArch64 add x8, xzr, #imm
                if mnem == "add" and len(ops) == 3:
                    if ops[1].strip().lower() in _ZERO_REGISTERS:
                        imm = _parse_immediate(ops[2])
                        if imm is not None:
                            return imm
                    return None

                # Any other write to the watched register (ldr, pop, add, etc.) clobbers it.
                return None

        curr = curr.getPrevious()
    return None


def _matches_contains(item: dict[str, Any], needle: str) -> bool:
    low = needle.lower()
    for key in ("name", "category", "function", "instruction", "address"):
        val = item.get(key)
        if val is not None and low in str(val).lower():
            return True
    num = item.get("number")
    if num is not None and low in str(num):
        return True
    return False


def resolve_syscalls(
    program: Any,
    *,
    contains: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, object]:
    """Scan decoded instructions for Linux syscalls and resolve syscall numbers.

    Only inspects decoded instructions from `program.getListing().getInstructions(True)`
    to prevent false positives in data sections.
    """
    arch = detect_arch(program)
    spec = _ARCH_SPECS.get(arch)
    if spec is None:
        return {
            "arch": arch,
            "total": 0,
            "offset": offset,
            "next_offset": None,
            "items": [],
        }

    listing = program.getListing()
    instructions = listing.getInstructions(True)
    sym_cache: dict[str, Any] = {}
    matched: list[dict[str, Any]] = []
    needle = contains.strip() if isinstance(contains, str) and contains.strip() else None

    for instr in instructions:
        is_direct = _is_direct_syscall_instruction(arch, instr)
        is_wrapper = False if is_direct else _is_wrapper_call_instruction(program, arch, instr)
        if not is_direct and not is_wrapper:
            continue

        func = _function_at_instruction(program, instr)
        func_name = str(func.getName()) if func is not None else None
        reg_names = spec["wrapper_regs"] if is_wrapper else spec["direct_regs"]
        aliases = spec["wrapper_aliases"] if is_wrapper else spec["direct_aliases"]

        number = _resolve_via_symbolic_propagator(program, func, instr, reg_names, sym_cache)
        if number is None:
            number = _resolve_via_backward_scan(
                program, func, instr, arch, aliases, via_wrapper=is_wrapper
            )

        if number is not None:
            meta = lookup_syscall(arch, number)
            name = meta["name"] if meta is not None else None
            category = meta["category"] if meta is not None else None
            confidence = "exact"
        else:
            name = None
            category = None
            confidence = "unresolved"

        item: dict[str, Any] = {
            "address": str(instr.getAddress()),
            "function": func_name,
            "instruction": str(instr),
            "via_wrapper": is_wrapper,
            "number": number,
            "name": name,
            "category": category,
            "confidence": confidence,
        }
        if needle is None or _matches_contains(item, needle):
            matched.append(item)

    total = len(matched)
    page = matched[offset : offset + limit]
    next_offset = offset + len(page) if offset + len(page) < total else None
    return {
        "arch": arch,
        "total": total,
        "offset": offset,
        "next_offset": next_offset,
        "items": page,
    }

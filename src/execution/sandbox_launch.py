#!/usr/bin/env python3
"""Fail-closed sandbox launcher used only by Cerberus isolated execution."""

from __future__ import annotations

import ctypes
import os
import sys

MS_BIND = 4096
MS_REC = 16384
MS_REMOUNT = 32
MS_RDONLY = 1
MNT_DETACH = 2
SYS_PIVOT_ROOT = 155
PR_SET_NO_NEW_PRIVS = 38
LINUX_CAPABILITY_VERSION_3 = 0x20080522
SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO = 0x00050001

# Deny mount-namespace escape and process inspection syscalls.
DENIED_SYSCALLS = (
    101,  # ptrace
    155,  # pivot_root
    165,  # mount
    166,  # umount2
    169,  # reboot
    246,  # kexec_load
    272,  # unshare
    308,  # setns
    321,  # bpf
)


def fail(message: str) -> None:
    sys.stderr.write(f"cerberus-sandbox: {message}\n")
    raise SystemExit(97)


def chk(result: int, message: str) -> None:
    if result != 0:
        fail(f"{message}: errno {ctypes.get_errno()}")


class CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def drop_capabilities(libc: ctypes.CDLL) -> None:
    header = CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
    data = (CapData * 2)()
    chk(libc.capset(ctypes.byref(header), data), "capset")


def install_seccomp() -> None:
    try:
        seccomp = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError as error:
        fail(f"libseccomp unavailable: {error}")
    ctx = seccomp.seccomp_init(SCMP_ACT_ALLOW)
    if not ctx:
        fail("seccomp_init failed")
    for number in DENIED_SYSCALLS:
        if seccomp.seccomp_rule_add(ctx, SCMP_ACT_ERRNO, number, 0) != 0:
            fail(f"seccomp rule {number} failed")
    if seccomp.seccomp_load(ctx) != 0:
        fail("seccomp_load failed")
    seccomp.seccomp_release(ctx)


def main() -> None:
    if len(sys.argv) < 3:
        fail("usage: sandbox_launch.py ROOT CMD [ARGS...]")
    root = sys.argv[1]
    argv = sys.argv[2:]
    libc = ctypes.CDLL(None, use_errno=True)

    for name in ("usr", "tmp", "proc", "dev"):
        os.makedirs(os.path.join(root, name), exist_ok=True)

    chk(libc.mount(root.encode(), root.encode(), None, MS_BIND | MS_REC, None), "bind root")
    chk(libc.mount(b"/usr", os.path.join(root, "usr").encode(), None, MS_BIND | MS_REC, None), "bind usr")
    chk(
        libc.mount(
            b"/usr",
            os.path.join(root, "usr").encode(),
            None,
            MS_REMOUNT | MS_BIND | MS_RDONLY,
            None,
        ),
        "remount usr ro",
    )
    for name, target in (("bin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")):
        path = os.path.join(root, name)
        if not os.path.lexists(path):
            os.symlink(target, path)
    chk(libc.mount(b"tmpfs", os.path.join(root, "tmp").encode(), b"tmpfs", 0, None), "tmpfs tmp")
    chk(libc.mount(b"tmpfs", os.path.join(root, "dev").encode(), b"tmpfs", 0, None), "tmpfs dev")
    chk(libc.mount(b"/proc", os.path.join(root, "proc").encode(), None, MS_BIND | MS_REC, None), "bind proc")

    os.chdir(root)
    os.mkdir("oldroot")
    chk(libc.syscall(SYS_PIVOT_ROOT, b".", b"oldroot"), "pivot_root")
    os.chdir("/")
    chk(libc.umount2(b"/oldroot", MNT_DETACH), "umount oldroot")
    os.rmdir("/oldroot")
    if os.path.exists("/oldroot") or os.path.exists("/etc/passwd") or os.path.exists("/etc/hostname"):
        fail("host filesystem still visible after pivot_root")

    chk(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
    drop_capabilities(libc)
    install_seccomp()
    os.chdir("/tmp")
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main()

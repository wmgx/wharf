import fcntl
import os
import pwd
import stat
import sys


def check_keys(info, uid):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        sys.exit("keys_type")
    if info.st_mode & 0o022:
        sys.exit("keys_mode")
    if info.st_uid != uid:
        sys.exit("keys_owner")


def install(home, uid, key):
    if not home.startswith("/") or "\n" in home or any(p in (".", "..") for p in home.split("/")):
        sys.exit("home_path")
    os.umask(0o077)
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open("/", flags)
        for part in home.split("/"):
            if part:
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
        if os.fstat(parent).st_mode & 0o022:
            sys.exit("home_mode")
    except OSError:
        sys.exit("home_path")

    try:
        try:
            os.mkdir(".ssh", 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        directory = os.open(".ssh", flags, dir_fd=parent)
        info = os.fstat(directory)
        if info.st_mode & 0o022:
            sys.exit("ssh_mode")
        if info.st_uid != uid:
            sys.exit("ssh_owner")
    except OSError:
        sys.exit("ssh_path")

    try:
        # 先检查已有文件，即使当前用户无法读写也能给出权限提示。加锁后再检查实际打开的文件。
        try:
            check_keys(os.stat("authorized_keys", dir_fd=directory, follow_symlinks=False), uid)
        except FileNotFoundError:
            pass
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("authorized_keys", flags, 0o600, dir_fd=directory)
        with os.fdopen(fd, "r+b") as out:
            fcntl.flock(fd, fcntl.LOCK_EX)
            check_keys(os.fstat(fd), uid)
            newline = b""
            for line in out:
                newline = b"" if line.endswith(b"\n") else b"\n"
                parts = line.split()
                if parts and not parts[0].startswith(b"#") and any(
                    parts[i:i + 2] == key.split() for i in range(len(parts) - 1)
                ):
                    return
            out.write(newline + key + b"\n")
    except OSError:
        sys.exit("keys_io")


if __name__ == "__main__":
    try:
        account = pwd.getpwnam(sys.argv[1])
    except (KeyError, OSError):
        sys.exit("account")
    try:
        os.initgroups(account.pw_name, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    except OSError:
        sys.exit("identity")
    install(account.pw_dir, account.pw_uid, sys.argv[2].encode("ascii"))

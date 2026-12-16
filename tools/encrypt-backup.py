"""Encrypt a private local backup for an independently held age recipient.

Console only. No web/broker action, key generation, restore, upload, removal,
or firewall change. The existing plaintext archive is deliberately retained.
"""
import argparse
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BACKUPS = Path("/var/backups/pveups")
AGE = Path("/usr/bin/age")
MAX_INPUT = 64 * 1024 * 1024
MAX_OUTPUT = MAX_INPUT + 1024 * 1024
HEADER = b"age-encryption.org/v1\n"
NAME = re.compile(r"(?:pveups-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\.tar\.gz|policy-(?:rollback-)?[0-9a-f]{32}\.json)")
RECIPIENT = re.compile(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")


def validate(name, recipient):
    if not NAME.fullmatch(name):
        raise ValueError("Select an existing private backup by filename.")
    # Native X25519 public recipients only; no plugin, SSH, passphrase,
    # recipient file or private identity can be supplied.
    if not RECIPIENT.fullmatch(recipient):
        raise ValueError("Expected a native age X25519 public recipient.")


def file_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def private_input(st, owner):
    if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_uid != owner or st.st_nlink != 1
            or not 0 < st.st_size <= MAX_INPUT):
        raise ValueError("Unsafe or oversized private backup.")


def trusted_binary():
    st = AGE.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0
            or st.st_mode & 0o022 or not st.st_mode & 0o111):
        raise ValueError("Verify the trusted Debian age executable.")


def check_parents(directory):
    for parent in directory.parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError("Unsafe backup parent directory.")


def encrypt(directory, name, recipient, *, owner=0, runner=subprocess.run):
    validate(name, recipient)
    directory = Path(directory)
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = None
    try:
        st = os.fstat(dfd)
        if st.st_uid != owner or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError("Unsafe private backup directory.")
        destination = name + ".age"
        # Refuse all existing destinations, including symlinks.
        try:
            os.stat(destination, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Encrypted copy already exists; never overwrite.")
        srcfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        with os.fdopen(srcfd, "rb") as source:
            original = os.fstat(source.fileno())
            private_input(original, owner)
            temporary = ".encrypt-" + secrets.token_hex(16)
            outfd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            0o600, dir_fd=dfd)
            with os.fdopen(outfd, "w+b") as output:
                os.fchmod(output.fileno(), 0o600)
                result = runner([str(AGE), "--encrypt", "--recipient", recipient],
                                stdin=source, stdout=output, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                timeout=60, check=False)
                output.flush()
                size = os.fstat(output.fileno()).st_size
                output.seek(0)
                if (result.returncode != 0 or not len(HEADER) < size <= MAX_OUTPUT
                        or output.read(len(HEADER)) != HEADER):
                    raise ValueError("Encryption failed; no encrypted copy published.")
                # Refuse changes to the source inode or replacement during export.
                if (file_identity(os.fstat(source.fileno())) != file_identity(original)
                        or file_identity(os.stat(name, dir_fd=dfd, follow_symlinks=False))
                        != file_identity(original)):
                    raise ValueError("Source backup changed during encryption.")
                os.fsync(output.fileno())
            # Exclusive atomic publication: never replace an existing archive.
            os.link(temporary, destination, src_dir_fd=dfd, dst_dir_fd=dfd,
                    follow_symlinks=False)
            os.unlink(temporary, dir_fd=dfd)
            temporary = None
            os.fsync(dfd)
        return destination
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=dfd)
            except FileNotFoundError:
                pass
        os.close(dfd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", help="Existing local backup filename (not a path)")
    parser.add_argument("--recipient", required=True, help="Independently verified public age recipient")
    args = parser.parse_args()
    try:
        validate(args.backup, args.recipient)
        os.umask(0o077)
        core = runpy.run_path(str(ROOT / "src/pveups.py"))
        core["administrator"]()
        core["vm_only"]()
        check_parents(BACKUPS)
        trusted_binary()
        destination = encrypt(BACKUPS, args.backup, args.recipient)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, "Encrypted backup refused or incomplete. Inspect private files at the console.\n")
    print("Encrypted export:", BACKUPS / destination)
    print("Original retained. Verify decryption off-controller before archiving or deleting anything.")


if __name__ == "__main__":
    main()

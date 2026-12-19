#!/usr/bin/env python3
"""Generate signed portable EA storage fixtures for shell tests.

The fixture deliberately uses the same OpenSSL-backed Ed25519 trust-anchor
contract as the installer/disposable-profile helpers. Tests that need a
malformed fixture mutate the generated files directly.
"""
import json
import os
import pathlib
import stat
import subprocess
import sys


def write_signed_identity(config_dir, installation_id, site_id, artifact,
                          release_version="test", data_root=None, config_root=None):
    config = pathlib.Path(config_dir)
    data_root = pathlib.Path(data_root) if data_root else config
    config_root = pathlib.Path(config_root) if config_root else config
    if not config.is_dir() or config.is_symlink():
        raise SystemExit("identity config root must be a directory")
    data_stat = os.stat(data_root, follow_symlinks=False)
    config_stat = os.stat(config_root, follow_symlinks=False)
    if not stat.S_ISDIR(data_stat.st_mode) or not stat.S_ISDIR(config_stat.st_mode):
        raise SystemExit("identity roots must be directories")
    payload = {
        "format": "o3k-installation-identity-v1",
        "profile": "early-access-v1",
        "authority": "installation-local",
        "backend": "postgresql",
        "installation_id": installation_id,
        "site_id": site_id,
        "release_version": release_version,
        "release_artifact_sha256": artifact,
        "data_root": str(data_root),
        "config_root": str(config_root),
        "data_root_device": data_stat.st_dev,
        "data_root_inode": data_stat.st_ino,
        "config_root_device": config_stat.st_dev,
        "config_root_inode": config_stat.st_ino,
    }
    write_signed_payload(config, payload)


def write_signed_payload(config_dir, payload):
    config = pathlib.Path(config_dir)
    config.mkdir(parents=True, exist_ok=True)
    payload_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    private_pem = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout
    public_der = subprocess.run(
        ["openssl", "pkey", "-pubout", "-outform", "DER"],
        input=private_pem, check=True, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ).stdout
    if len(public_der) != 44 or public_der[:12] != bytes.fromhex(
            "302a300506032b6570032100"):
        raise SystemExit("unexpected Ed25519 public key encoding")
    public_raw = public_der[-32:]
    with tempfile_memfd(private_pem) as key_fd, tempfile_memfd(payload_bytes) as payload_fd:
        signature = subprocess.run(
            [
                "openssl", "pkeyutl", "-sign",
                "-inkey", f"/proc/self/fd/{key_fd}", "-keyform", "PEM",
                "-rawin", "-in", f"/proc/self/fd/{payload_fd}",
            ],
            pass_fds=(key_fd, payload_fd),
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout
    if len(signature) != 64:
        raise SystemExit("unexpected Ed25519 signature length")
    envelope = {
        "payload": payload,
        "signature": signature.hex(),
        "verification_key": public_raw.hex(),
    }
    encoded = json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    anchor_path = config / "installation-local.key"
    identity_path = config / "installation-identity.json"
    _write(anchor_path, public_raw, 0o644)
    _write(identity_path, encoded, 0o644)


class tempfile_memfd:
    def __init__(self, data):
        self.data = data
        self.fd = None

    def __enter__(self):
        self.fd = os.memfd_create("o3k-ea-fixture")
        os.write(self.fd, self.data)
        os.lseek(self.fd, 0, os.SEEK_SET)
        return self.fd

    def __exit__(self, *args):
        if self.fd is not None:
            os.close(self.fd)


def _write(path, data, mode):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(2)
    command = sys.argv[1]
    if command == "write-identity":
        if len(sys.argv) not in (6, 7, 9):
            raise SystemExit(2)
        args = sys.argv[2:]
        if len(sys.argv) == 6:
            write_signed_identity(args[0], args[1], args[2], args[3])
        elif len(sys.argv) == 7:
            write_signed_identity(args[0], args[1], args[2], args[3], args[4])
        else:
            write_signed_identity(
                args[0], args[1], args[2], args[3], args[4], args[5], args[6]
            )
    elif command == "write-payload":
        if len(sys.argv) != 4:
            raise SystemExit(2)
        payload = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise SystemExit(2)
        write_signed_payload(sys.argv[2], payload)
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
# Sourced by install.sh; this is the authoritative pre-LVM storage admission
# boundary. Arguments: mode config-dir selected-vg selected-pool namespace.

# One embedded strict Python implementation shared by all shell entry points.
# It uses directory-relative descriptor reads (never following symlinks),
# checks complete parent chains and pre/post/path snapshots, verifies the
# Ed25519 installation identity against the raw trust anchor with OpenSSL, and
# enforces the canonical transaction/intent/attempt grammar in ADR-0193 §3.2.
O3K_STORAGE_PY_MODULE="$(cat <<'PY'
import ctypes
import errno
import grp
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import stat
import subprocess
import sys
import tempfile

TESTING = os.environ.get("O3K_TRANSACTION_TESTING", "0") == "1"
EUID = os.geteuid()
EGID = os.getegid()
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
SAFE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SYSFS_RE = re.compile(r"^/sys/[A-Za-z0-9._/+:@-]+$")
DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9._+:-]+$")
UUID_RE = re.compile(r"^[A-Za-z0-9!#]{6}(?:-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")
UUID_CANONICAL = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PHASES = ("disk-selected", "pv-created", "vg-created", "pool-created", "owned")
PHASE_RANK = {phase: index for index, phase in enumerate(PHASES)}
# Non-creation observations are allowed only for the exact operations and
# phases below. Cleanup/teardown steps stay in the durable transaction's
# current phase and never advance creation phase or authorise removal by
# tags alone.
OBSERVED_OPERATION_PHASES = {
    "scope-tag": ("pool-created", "owned"),
    "scope-handoff": ("pool-created", "owned"),
    "vg-deactivate": ("vg-created", "pool-created", "owned"),
    "vg-remove": ("vg-created", "pool-created", "owned"),
    "pv-remove": ("pv-created", "vg-created", "pool-created", "owned"),
}
IDENTITY_PAYLOAD_KEYS = (
    "format", "profile", "authority", "backend", "installation_id",
    "site_id", "release_version", "release_artifact_sha256", "data_root",
    "config_root", "data_root_device", "data_root_inode",
    "config_root_device", "config_root_inode",
)
TX_FIELDS = (
    "artifact_sha256", "installation_id", "site_id", "transaction_id",
    "device", "device_dev_t", "device_sysfs_path", "device_identity",
    "vg", "pool", "phase", "pv_uuid", "vg_uuid", "pool_uuid",
    "attempt_id", "attempt_seq",
)


def fail(message="invalid storage state"):
    print(f"o3k-storage: {message}", file=sys.stderr)
    raise SystemExit(2)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def parse_json(raw, label):
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError("invalid JSON constant")),
        )
    except (ValueError, UnicodeError) as error:
        fail(f"malformed {label}: {error}")
    return value


def snapshot(st):
    return (
        st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
        st.st_size, st.st_nlink, st.st_mtime_ns, st.st_ctime_ns,
    )


def owner_ok(st):
    return st.st_uid == 0 or (TESTING and st.st_uid == EUID)


def dir_ok(st):
    if not stat.S_ISDIR(st.st_mode) or not owner_ok(st):
        return False
    if st.st_mode & 0o022:
        # The isolated test seam may run under a sticky temporary parent.
        return TESTING and bool(st.st_mode & 0o1000)
    return True


def split_absolute(path):
    if not isinstance(path, str) or not path.startswith("/"):
        fail("path is not absolute")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts[1:]):
        fail("unsafe path component")
    if path == "/":
        return []
    return parts[1:]


def dir_identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode)


def open_parent(path):
    parts = split_absolute(path)
    if not parts:
        fail("path has no file name")
    parent_parts, name = parts[:-1], parts[-1]
    fd = os.open("/", O_DIR)
    chain = []
    try:
        st = os.fstat(fd)
        if not dir_ok(st):
            fail("unsafe root directory posture")
        chain.append(dir_identity(st))
        for part in parent_parts:
            try:
                nxt = os.open(part, O_DIR, dir_fd=fd)
            except OSError:
                fail("unsafe or unavailable parent directory")
            st = os.fstat(nxt)
            if not dir_ok(st):
                os.close(nxt)
                fail("unsafe parent directory posture")
            chain.append(dir_identity(st))
            os.close(fd)
            fd = nxt
        return fd, name, chain
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def reopen_parent_matches(path, expected_chain):
    fd, name, chain = open_parent(path)
    try:
        if chain != expected_chain:
            fail("parent chain changed during read")
        return name
    finally:
        os.close(fd)


def posture_ok(st, mode, gid):
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return False
    if not owner_ok(st):
        return False
    if stat.S_IMODE(st.st_mode) != mode:
        return False
    if st.st_gid == gid:
        return True
    return TESTING and st.st_gid in (0, EGID)


def read_controlled(path, mode, min_len, max_len, gid=0):
    dir_fd, name, chain = open_parent(path)
    try:
        try:
            path_before_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            fail("controlled file unavailable")
        if stat.S_ISLNK(path_before_st.st_mode):
            fail("symlink is not a controlled file")
        path_before = snapshot(path_before_st)
        if not posture_ok(path_before_st, mode, gid):
            fail("unsafe controlled file posture")
        if path_before_st.st_size < min_len or path_before_st.st_size > max_len:
            fail("controlled file size out of bounds")
        try:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=dir_fd,
            )
        except OSError:
            fail("controlled file cannot be opened safely")
        try:
            before_st = os.fstat(fd)
            before = snapshot(before_st)
            if not posture_ok(before_st, mode, gid):
                fail("unsafe controlled file posture")
            if before_st.st_size < min_len or before_st.st_size > max_len:
                fail("controlled file size out of bounds")
            if before != path_before:
                fail("controlled file changed before read")
            chunks = []
            remaining = max_len + 1
            while remaining > 0:
                data = os.read(fd, min(65536, remaining))
                if not data:
                    break
                chunks.append(data)
                remaining -= len(data)
            raw = b"".join(chunks)
            try:
                path_after = snapshot(os.stat(name, dir_fd=dir_fd, follow_symlinks=False))
            except OSError:
                fail("controlled file path changed during read")
            after_st = os.fstat(fd)
            after = snapshot(after_st)
            if (len(raw) != before_st.st_size or len(raw) > max_len
                    or path_after != before or after != before):
                fail("controlled file changed during read")
        finally:
            os.close(fd)
        reopen_parent_matches(path, chain)
        return raw
    finally:
        os.close(dir_fd)


def read_text_controlled(path, mode, min_len, max_len, gid=0):
    raw = read_controlled(path, mode, min_len, max_len, gid)
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        fail("controlled record is not UTF-8")


def _write_temp(dir_fd, temporary, data, mode):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600, dir_fd=dir_fd)
    try:
        offset = 0
        while offset < len(data):
            offset += os.write(fd, data[offset:])
        os.fchmod(fd, mode)
        if EUID == 0:
            os.fchown(fd, 0, 0)
        os.fsync(fd)
    finally:
        os.close(fd)


def write_exclusive_atomic(path, data, mode=0o600):
    dir_fd, name, chain = open_parent(path)
    temporary = name + ".tmp-" + os.urandom(12).hex()
    try:
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            fail("target already exists")
        except FileNotFoundError:
            pass
        _write_temp(dir_fd, temporary, data, mode)
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            fail("target appeared during publication")
        except FileNotFoundError:
            pass
        os.rename(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
        reopen_parent_matches(path, chain)
    finally:
        try:
            os.stat(temporary, dir_fd=dir_fd, follow_symlinks=False)
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)


def replace_atomic(path, data, mode=0o600):
    dir_fd, name, chain = open_parent(path)
    temporary = name + ".tmp-" + os.urandom(12).hex()
    try:
        before_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if (not stat.S_ISREG(before_st.st_mode) or before_st.st_nlink != 1
                or not owner_ok(before_st) or stat.S_IMODE(before_st.st_mode) != mode):
            fail("replacement target posture invalid")
        before = snapshot(before_st)
        _write_temp(dir_fd, temporary, data, mode)
        after_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if snapshot(after_st) != before:
            fail("replacement target changed before rename")
        os.replace(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
        reopen_parent_matches(path, chain)
    finally:
        try:
            os.stat(temporary, dir_fd=dir_fd, follow_symlinks=False)
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)


def read_small_regular(path, max_bytes, require_root=False, allow_zero_size_virtual=False):
    try:
        info = os.lstat(path)
    except OSError:
        fail("file unavailable")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        fail("file is not a regular non-symlink file")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        fail("file cannot be opened safely")
    try:
        before_st = os.fstat(fd)
        before = snapshot(before_st)
        if (not stat.S_ISREG(before_st.st_mode) or before_st.st_nlink != 1
                or before_st.st_size > max_bytes
                or (require_root and before_st.st_uid != 0)
                or before_st.st_mode & 0o022):
            fail("unsafe file posture")
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after_st = os.fstat(fd)
        after = snapshot(after_st)
        size_matches = (len(raw) == before_st.st_size
                        or (allow_zero_size_virtual and before_st.st_size == 0
                            and len(raw) <= max_bytes))
        if not size_matches or len(raw) > max_bytes or after != before:
            fail("file changed during read")
        return raw
    finally:
        os.close(fd)


def open_directory(path, require_mode=None):
    parts = split_absolute(path)
    fd = os.open("/", O_DIR)
    chain = []
    try:
        st = os.fstat(fd)
        if not dir_ok(st):
            fail("unsafe root directory posture")
        chain.append(dir_identity(st))
        for index, part in enumerate(parts):
            try:
                nxt = os.open(part, O_DIR, dir_fd=fd)
            except OSError:
                fail("unsafe or unavailable directory")
            st = os.fstat(nxt)
            if not dir_ok(st):
                os.close(nxt)
                fail("unsafe directory posture")
            immediate = index == len(parts) - 1
            if immediate and require_mode is not None:
                if stat.S_IMODE(st.st_mode) != require_mode:
                    os.close(nxt)
                    fail("unsafe directory mode")
            chain.append(dir_identity(st))
            os.close(fd)
            fd = nxt
        return fd, chain
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def safe_identifier(value):
    return isinstance(value, str) and SAFE.fullmatch(value) is not None


def safe_absolute_path(value):
    return (
        isinstance(value, str) and 2 <= len(value) <= 512
        and value.startswith("/") and not value.endswith("/")
        and "//" not in value
        and all(0x21 <= ord(char) <= 0x7e for char in value)
        and all(part not in ("", ".", "..") for part in value.split("/")[1:])
    )


def validate_identity_payload(payload):
    if not isinstance(payload, dict) or tuple(payload.keys()) != IDENTITY_PAYLOAD_KEYS:
        # JSON order is not semantically significant; exact key set is.
        if not isinstance(payload, dict) or set(payload.keys()) != set(IDENTITY_PAYLOAD_KEYS):
            fail("identity payload has missing or unexpected fields")
    if (payload["format"] != "o3k-installation-identity-v1"
            or payload["profile"] != "early-access-v1"
            or payload["authority"] != "installation-local"
            or payload["backend"] != "postgresql"):
        fail("identity payload constants mismatch")
    if (not isinstance(payload["installation_id"], str)
            or not UUID_CANONICAL.fullmatch(payload["installation_id"])
            or not isinstance(payload["site_id"], str)
            or not UUID_CANONICAL.fullmatch(payload["site_id"])):
        fail("identity identifiers malformed")
    if not isinstance(payload["release_artifact_sha256"], str) or not HEX64.fullmatch(payload["release_artifact_sha256"]):
        fail("identity artifact digest malformed")
    version = payload["release_version"]
    if (not isinstance(version, str) or not (1 <= len(version) <= 128)
            or not all(char.isascii() and (char.isalnum() or char in "._+-:") for char in version)):
        fail("identity release version malformed")
    if not safe_absolute_path(payload["data_root"]) or not safe_absolute_path(payload["config_root"]):
        fail("identity roots malformed")
    for key in ("data_root_device", "data_root_inode", "config_root_device", "config_root_inode"):
        value = payload[key]
        if type(value) is not int or value < 0 or value > 2**64 - 1:
            fail(f"identity {key} malformed")


def verify_ed25519(public_key, message, signature):
    der = bytes.fromhex("302a300506032b6570032100") + public_key
    with tempfile.TemporaryDirectory() as directory:
        der_path = os.path.join(directory, "key.der")
        msg_path = os.path.join(directory, "message")
        sig_path = os.path.join(directory, "signature")
        with open(der_path, "wb") as handle:
            handle.write(der)
        with open(msg_path, "wb") as handle:
            handle.write(message)
        with open(sig_path, "wb") as handle:
            handle.write(signature)
        result = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", der_path,
                "-keyform", "DER", "-rawin", "-in", msg_path, "-sigfile", sig_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode != 0:
            fail("identity signature verification failed")


def load_identity(identity_path):
    anchor_path = os.path.join(os.path.dirname(identity_path), "installation-local.key")
    anchor = read_controlled(anchor_path, 0o644, 32, 32)
    raw = read_controlled(identity_path, 0o644, 2, 16384)
    value = parse_json(raw, "installation identity")
    if not isinstance(value, dict) or set(value.keys()) != {"payload", "verification_key", "signature"}:
        fail("identity envelope has missing or unexpected fields")
    payload = value["payload"]
    validate_identity_payload(payload)
    verification_key = value["verification_key"]
    signature = value["signature"]
    if not isinstance(verification_key, str) or not HEX64.fullmatch(verification_key):
        fail("identity verification_key malformed")
    if not isinstance(signature, str) or not HEX128.fullmatch(signature):
        fail("identity signature malformed")
    if bytes.fromhex(verification_key) != anchor:
        fail("identity verification_key does not match trust anchor")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    verify_ed25519(anchor, canonical, bytes.fromhex(signature))
    return payload


def load_ownership_key(key_path):
    raw = read_controlled(key_path, 0o600, 64, 64)
    try:
        secret = raw.decode("ascii")
    except UnicodeError:
        fail("ownership key is not ASCII")
    if not HEX64.fullmatch(secret):
        fail("ownership key malformed")
    return secret


def o3k_gid():
    try:
        gid = grp.getgrnam("o3k").gr_gid
    except KeyError:
        if TESTING:
            return EGID
        fail("o3k group is unavailable")
    return gid


def projection_gid_ok(gid):
    if gid == o3k_gid():
        return True
    return TESTING and gid in (0, EGID)


def scope_marker(secret, installation_id, namespace, kind):
    secret = secret.encode("ascii")
    namespace = namespace.encode("utf-8")
    return hmac.new(secret, installation_id.encode() + b'\0' + namespace + b'\0' + kind.encode() + b'\0', hashlib.sha256).hexdigest()


def parse_transaction_text(raw, label="transaction"):
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        fail(f"{label} is not UTF-8")
    if not text.endswith("\n") or "\r" in text or len(raw) > 16384:
        fail(f"{label} is not canonical")
    lines = text.splitlines()
    if not lines or lines[0] != "o3k-storage-transaction-v2":
        fail(f"{label} header mismatch")
    fields = {}
    order = []
    for line in lines[1:]:
        if "=" not in line:
            fail(f"{label} malformed line")
        key, value = line.split("=", 1)
        if key not in TX_FIELDS or key in fields:
            fail(f"{label} malformed field")
        fields[key] = value
        order.append(key)
    expected_order = [field for field in TX_FIELDS if field in fields]
    if order != expected_order:
        fail(f"{label} fields are not in canonical order")
    base = TX_FIELDS[:11]
    if any(field not in fields for field in base):
        fail(f"{label} lacks required base field")
    if not HEX64.fullmatch(fields["artifact_sha256"]):
        fail(f"{label} artifact malformed")
    if (not UUID_CANONICAL.fullmatch(fields["installation_id"])
            or not UUID_CANONICAL.fullmatch(fields["site_id"])):
        fail(f"{label} identity malformed")
    if not HEX64.fullmatch(fields["transaction_id"]):
        fail(f"{label} transaction id malformed")
    if not DEVICE_RE.fullmatch(fields["device"]) or ".." in fields["device"]:
        fail(f"{label} device malformed")
    if not re.fullmatch(r"[0-9]+:[0-9]+", fields["device_dev_t"]):
        fail(f"{label} dev_t malformed")
    if not SYSFS_RE.fullmatch(fields["device_sysfs_path"]) or any(
        part in ("", ".", "..") for part in fields["device_sysfs_path"].split("/")[2:]
    ):
        fail(f"{label} sysfs malformed")
    identity = re.fullmatch(r"(ID_SERIAL|ID_WWN)=([\x21-\x7e]{1,256})", fields["device_identity"])
    if not identity:
        fail(f"{label} device identity malformed")
    if (not safe_identifier(fields["vg"]) or not safe_identifier(fields["pool"])
            or fields["vg"] == fields["pool"]):
        fail(f"{label} scope names malformed")
    phase = fields["phase"]
    if phase not in PHASE_RANK:
        fail(f"{label} phase malformed")
    if "pv_uuid" in fields and not UUID_RE.fullmatch(fields["pv_uuid"]):
        fail(f"{label} pv_uuid malformed")
    if "vg_uuid" in fields and not UUID_RE.fullmatch(fields["vg_uuid"]):
        fail(f"{label} vg_uuid malformed")
    if "pool_uuid" in fields and not UUID_RE.fullmatch(fields["pool_uuid"]):
        fail(f"{label} pool_uuid malformed")
    if ("attempt_id" in fields) != ("attempt_seq" in fields):
        fail(f"{label} attempt pair incomplete")
    if "attempt_id" in fields:
        if not HEX16.fullmatch(fields["attempt_id"]):
            fail(f"{label} attempt_id malformed")
        if not re.fullmatch(r"[1-9][0-9]*", fields["attempt_seq"]):
            fail(f"{label} attempt_seq malformed")
    rank = PHASE_RANK[phase]
    required_uuids = []
    if rank >= 1:
        required_uuids.append("pv_uuid")
    if rank >= 2:
        required_uuids.append("vg_uuid")
    if rank >= 3:
        required_uuids.append("pool_uuid")
    if rank >= 1 and "attempt_id" not in fields:
        fail(f"{label} lacks attempt record fields")
    if rank == 0 and ("pv_uuid" in fields or "vg_uuid" in fields or "pool_uuid" in fields or "attempt_id" in fields):
        fail(f"{label} disk-selected phase has later fields")
    if any(key not in fields for key in required_uuids):
        fail(f"{label} lacks phase UUID")
    if rank < 3 and "pool_uuid" in fields:
        fail(f"{label} premature pool_uuid")
    if rank < 2 and "vg_uuid" in fields:
        fail(f"{label} premature vg_uuid")
    return fields


def read_transaction(tx_path):
    raw = read_controlled(tx_path, 0o600, 2, 16384)
    return parse_transaction_text(raw)


def parse_attempt_text(raw, kind, filename):
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        fail("attempt record is not UTF-8")
    if not text.endswith("\n") or "\r" in text or len(raw) > 16384:
        fail("attempt record is not canonical")
    lines = text.splitlines()
    expected_header = "o3k-storage-intent-v1" if kind == "intent" else "o3k-storage-attempt-v1"
    if not lines or lines[0] != expected_header:
        fail("attempt record header mismatch")
    if kind == "intent":
        expected = ("transaction_id", "attempt_id", "seq", "operation", "target", "phase")
    else:
        expected = ("transaction_id", "attempt_id", "seq", "phase")
    fields = {}
    order = []
    for line in lines[1:]:
        if "=" not in line:
            fail("attempt record malformed line")
        key, value = line.split("=", 1)
        if key in fields:
            fail("attempt record duplicate field")
        fields[key] = value
        order.append(key)
    if kind == "intent":
        if tuple(order) != expected:
            fail("intent fields malformed")
    else:
        if len(order) < 5 or tuple(order[:4]) != expected:
            fail("attempt record fields malformed")
        details = order[4:]
        if len(details) != 1 or details[0] not in ("pv_uuid", "vg_uuid", "pool_uuid", "observed"):
            fail("attempt record detail malformed")
    if not HEX64.fullmatch(fields["transaction_id"]):
        fail("attempt transaction_id malformed")
    if not HEX16.fullmatch(fields["attempt_id"]) or fields["attempt_id"] != filename:
        fail("attempt id malformed")
    if not re.fullmatch(r"[1-9][0-9]*", fields["seq"]):
        fail("attempt seq malformed")
    if fields["phase"] not in PHASE_RANK or fields["phase"] == "disk-selected":
        fail("attempt phase malformed")
    if kind == "intent":
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", fields["operation"]):
            fail("intent operation malformed")
        target = fields["target"]
        if (not target or len(target) > 512
                or any(not (0x21 <= ord(char) <= 0x7e) for char in target)):
            fail("intent target malformed")
    else:
        for key in ("pv_uuid", "vg_uuid", "pool_uuid"):
            if key in fields and not UUID_RE.fullmatch(fields[key]):
                fail("attempt UUID malformed")
        if "observed" in fields:
            observed = fields["observed"]
            if (not observed or len(observed) > 512
                    or any(not (0x20 <= ord(char) <= 0x7e) for char in observed)):
                fail("attempt observation malformed")
    return fields


def list_transaction_dir(tx_dir):
    fd, chain = open_directory(tx_dir, require_mode=0o700)
    try:
        names = sorted(os.listdir(fd))
    finally:
        os.close(fd)
    allowed = {"o3k-storage-transaction", "o3k-storage-transaction.lock"}
    for name in names:
        if name in allowed:
            continue
        if re.fullmatch(r"attempt-[0-9a-f]{16}\.(intent|record)", name):
            continue
        if re.fullmatch(r"rebuild-audit-[0-9a-f]{64}-[0-9]+-[0-9]+-[0-9]+\.json", name):
            continue
        if re.fullmatch(r"\.o3k-rebuild-audit-tmp-[0-9a-f]{24}", name):
            continue
        fail(f"unexpected file in transaction directory: {name}")
    return names, chain


def validate_attempts(tx_dir, tx=None, pending_attempt=None, pending_phase=None):
    tx_path = os.path.join(tx_dir, "o3k-storage-transaction")
    if tx is None:
        tx = read_transaction(tx_path)
    names, chain = list_transaction_dir(tx_dir)
    intents = {}
    records = {}
    seq_owner = {}
    for name in names:
        match = re.fullmatch(r"attempt-([0-9a-f]{16})\.(intent|record)", name)
        if not match:
            continue
        attempt_id, kind = match.groups()
        path = os.path.join(tx_dir, name)
        raw = read_controlled(path, 0o600, 2, 16384)
        fields = parse_attempt_text(raw, kind, attempt_id)
        if fields["transaction_id"] != tx["transaction_id"]:
            fail("attempt transaction identity mismatch")
        seq = int(fields["seq"])
        if seq in seq_owner and seq_owner[seq] != attempt_id:
            fail("duplicate attempt sequence")
        seq_owner[seq] = attempt_id
        if kind == "intent":
            intents[attempt_id] = fields
        else:
            records[attempt_id] = fields
    for attempt_id, record in records.items():
        intent = intents.get(attempt_id)
        if intent is None:
            fail("attempt record lacks intent")
        if (intent["seq"] != record["seq"] or intent["phase"] != record["phase"]):
            fail("attempt intent/record mismatch")
        phase = record["phase"]
        detail = next(key for key in ("pv_uuid", "vg_uuid", "pool_uuid", "observed") if key in record)
        if detail == "observed":
            allowed_phases = OBSERVED_OPERATION_PHASES.get(intent["operation"])
            if allowed_phases is None or phase not in allowed_phases:
                fail("attempt observation lacks matching operation")
        else:
            if phase == "pv-created" and detail != "pv_uuid":
                fail("attempt record kind does not match phase")
            if phase == "vg-created" and detail != "vg_uuid":
                fail("attempt record kind does not match phase")
            if phase == "pool-created" and detail != "pool_uuid":
                fail("attempt record kind does not match phase")
            if phase == "owned":
                fail("attempt record kind does not match phase")
        for key in ("pv_uuid", "vg_uuid", "pool_uuid"):
            if key in record and key in tx and record[key] != tx[key]:
                fail("attempt UUID does not match transaction")
    ordered_records = sorted(records.values(), key=lambda item: int(item["seq"]))
    previous_rank = -1
    for record in ordered_records:
        rank = PHASE_RANK[record["phase"]]
        if rank < previous_rank:
            fail("attempt phase regression")
        previous_rank = rank
    for phase, key in (("pv-created", "pv_uuid"), ("vg-created", "vg_uuid"),
                       ("pool-created", "pool_uuid")):
        rank = PHASE_RANK[phase]
        if PHASE_RANK[tx["phase"]] >= rank:
            if key not in tx or not any(record.get(key) == tx[key] for record in ordered_records):
                fail("transaction UUID lacks a matching observation record")
    tx_rank = PHASE_RANK[tx["phase"]]
    if "attempt_id" in tx:
        tx_record = records.get(tx["attempt_id"])
        if (tx_record is None or tx_record["seq"] != tx["attempt_seq"]
                or tx_record["phase"] != tx["phase"]):
            fail("transaction attempt fields do not match a phase record")
    else:
        if tx_rank != 0:
            fail("transaction advanced without attempt fields")
        for record in ordered_records:
            if (pending_attempt is None or record["attempt_id"] != pending_attempt
                    or PHASE_RANK[record["phase"]] != 1):
                fail("transaction lacks attempt fields with prior observation")
    if pending_attempt is not None:
        if not ordered_records:
            fail("pending observation record absent")
        last = ordered_records[-1]
        if last["attempt_id"] != pending_attempt or last["phase"] != pending_phase:
            fail("pending observation record is not the latest record")
        pending_rank = PHASE_RANK[pending_phase]
        if not (tx_rank == pending_rank or tx_rank == pending_rank - 1):
            fail("pending observation is inconsistent with transaction phase")
        if max(PHASE_RANK[item["phase"]] for item in ordered_records) != pending_rank:
            fail("pending observation phase is not the highest record")
    else:
        if ordered_records:
            if max(PHASE_RANK[item["phase"]] for item in ordered_records) != tx_rank:
                fail("transaction phase does not match highest observation record")
        elif tx_rank != 0:
            fail("transaction advanced without an observation record")
    # Dangling intents are crash debris; they must be unique and valid but do
    # not by themselves advance the transaction.
    # Revalidate parent chain after reading all records.
    fd, new_chain = open_directory(tx_dir, require_mode=0o700)
    os.close(fd)
    if new_chain != chain:
        fail("transaction directory changed during validation")
    return tx


def format_transaction(fields):
    lines = ["o3k-storage-transaction-v2"]
    for key in TX_FIELDS:
        if key in fields:
            lines.append(f"{key}={fields[key]}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def format_intent(fields):
    lines = ["o3k-storage-intent-v1"]
    for key in ("transaction_id", "attempt_id", "seq", "operation", "target", "phase"):
        lines.append(f"{key}={fields[key]}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def format_record(fields):
    lines = ["o3k-storage-attempt-v1"]
    for key in ("transaction_id", "attempt_id", "seq", "phase"):
        lines.append(f"{key}={fields[key]}")
    for key in ("pv_uuid", "vg_uuid", "pool_uuid", "observed"):
        if key in fields:
            lines.append(f"{key}={fields[key]}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def cmd_identity_values(args):
    if len(args) != 1:
        fail()
    payload = load_identity(args[0])
    print(payload["installation_id"])
    print(payload["site_id"])
    print(payload["release_artifact_sha256"])


def cmd_scope_digest(args):
    if len(args) != 4:
        fail()
    identity_path, key_path, namespace, kind = args
    if kind not in ("storage", "pool") or not safe_identifier(namespace):
        fail("scope digest arguments malformed")
    payload = load_identity(identity_path)
    secret = load_ownership_key(key_path)
    print(scope_marker(secret, payload["installation_id"], namespace, kind))


def cmd_projection_validate(args):
    if len(args) not in (6, 7):
        fail()
    projection_path, identity_path, key_path, namespace, expected_vg, expected_pool = args[:6]
    transaction_path = args[6] if len(args) == 7 and args[6] else None
    if (not safe_identifier(namespace) or not safe_identifier(expected_vg)
            or not safe_identifier(expected_pool) or expected_vg == expected_pool):
        fail("scope names malformed")
    payload = load_identity(identity_path)
    secret = load_ownership_key(key_path)
    try:
        gid = o3k_gid()
    except SystemExit:
        if not TESTING:
            raise
        gid = EGID
    # Projection file is root:o3k 0640; testing admits euid/egid.
    dir_fd, name, chain = open_parent(projection_path)
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o640
                and owner_ok(st) and projection_gid_ok(st.st_gid)):
            fail("unsafe scope projection posture")
    except OSError:
        fail("scope projection unavailable")
    finally:
        os.close(dir_fd)
    raw = read_controlled(projection_path, 0o640, 2, 16384, gid=gid)
    record = parse_json(raw, "scope projection")
    top_keys = {
        "schema", "transaction_id", "installation_id", "site_id",
        "release_artifact_sha256", "device", "pv", "volume_group",
        "thin_pool", "markers", "membership",
    }
    if not isinstance(record, dict) or set(record.keys()) != top_keys:
        fail("scope projection has missing or unexpected fields")
    if record["schema"] != "o3k-storage-scope-v1":
        fail("scope projection schema mismatch")
    if not isinstance(record["transaction_id"], str) or not HEX64.fullmatch(record["transaction_id"]):
        fail("invalid transaction_id")
    if record["installation_id"] != payload["installation_id"] or record["site_id"] != payload["site_id"]:
        fail("scope projection identity mismatch")
    if record["release_artifact_sha256"] != payload["release_artifact_sha256"]:
        fail("scope projection artifact mismatch")

    def exact_object(value, keys):
        if not isinstance(value, dict) or set(value.keys()) != set(keys):
            fail("scope projection nested object malformed")
        return value

    device = exact_object(record["device"], ("path", "dev_t", "sysfs_path", "identity_kind", "identity_value"))
    if not isinstance(device["path"], str) or not DEVICE_RE.fullmatch(device["path"]) or ".." in device["path"]:
        fail("invalid device path")
    if not isinstance(device["dev_t"], str) or not re.fullmatch(r"[0-9]+:[0-9]+", device["dev_t"]):
        fail("invalid device dev_t")
    if not isinstance(device["sysfs_path"], str) or not SYSFS_RE.fullmatch(device["sysfs_path"]) or any(
        part in ("", ".", "..") for part in device["sysfs_path"].split("/")[2:]
    ):
        fail("invalid device sysfs_path")
    if device["identity_kind"] not in ("ID_SERIAL", "ID_WWN"):
        fail("invalid device identity_kind")
    if (not isinstance(device["identity_value"], str)
            or not (1 <= len(device["identity_value"]) <= 256)
            or any(not (0x21 <= ord(char) <= 0x7e) for char in device["identity_value"])):
        fail("invalid device identity_value")
    pv = exact_object(record["pv"], ("name", "uuid", "vg_uuid"))
    vg = exact_object(record["volume_group"], ("name", "uuid", "type", "pv_count"))
    pool = exact_object(record["thin_pool"], ("name", "uuid", "vg_uuid", "type"))
    markers = exact_object(record["markers"], ("storage_scope", "pool_scope", "transaction_tag", "installation_tag"))
    membership = exact_object(record["membership"], ("sole_pv", "sole_thin_pool"))
    if pv["name"] != device["path"] or not isinstance(pv["uuid"], str) or not UUID_RE.fullmatch(pv["uuid"]) \
            or not isinstance(pv["vg_uuid"], str) or not UUID_RE.fullmatch(pv["vg_uuid"]):
        fail("invalid PV binding")
    if (vg["type"] != "vg" or type(vg["pv_count"]) is not int or vg["pv_count"] != 1
            or vg["name"] != expected_vg or not isinstance(vg["uuid"], str) or not UUID_RE.fullmatch(vg["uuid"])):
        fail("invalid VG binding")
    if (pool["type"] != "thin-pool" or pool["name"] != expected_pool
            or not isinstance(pool["uuid"], str) or not UUID_RE.fullmatch(pool["uuid"])
            or not isinstance(pool["vg_uuid"], str) or not UUID_RE.fullmatch(pool["vg_uuid"])):
        fail("invalid thin-pool binding")
    if pv["vg_uuid"] != vg["uuid"] or pool["vg_uuid"] != vg["uuid"] or vg["name"] == pool["name"]:
        fail("inconsistent VG UUID binding")
    if membership["sole_pv"] is not True or membership["sole_thin_pool"] is not True:
        fail("invalid sole membership")
    for key, prefix in (("storage_scope", "o3k_storage_"), ("pool_scope", "o3k_pool_"),
                        ("transaction_tag", "o3k_tx_"), ("installation_tag", "o3k_inst_")):
        value = markers[key]
        if not isinstance(value, str) or not re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", value):
            fail("invalid scope marker syntax")
    if markers["storage_scope"] != "o3k_storage_" + scope_marker(secret, payload["installation_id"], namespace, "storage"):
        fail("storage scope marker mismatch")
    if markers["pool_scope"] != "o3k_pool_" + scope_marker(secret, payload["installation_id"], namespace, "pool"):
        fail("pool scope marker mismatch")
    if markers["transaction_tag"] != "o3k_tx_" + record["transaction_id"]:
        fail("transaction tag mismatch")
    if markers["installation_tag"] != "o3k_inst_" + hashlib.sha256(payload["installation_id"].encode()).hexdigest():
        fail("installation tag mismatch")
    if transaction_path:
        tx = validate_attempts(os.path.dirname(transaction_path), read_transaction(transaction_path))
        if tx["phase"] != "owned":
            fail("transaction is not owned")
        if (tx["artifact_sha256"] != payload["release_artifact_sha256"]
                or tx["installation_id"] != payload["installation_id"]
                or tx["site_id"] != payload["site_id"]):
            fail("transaction authority mismatch")
        if tx["transaction_id"] != record["transaction_id"]:
            fail("transaction id mismatch")
        if (tx["device"] != device["path"] or tx["device_dev_t"] != device["dev_t"]
                or tx["device_sysfs_path"] != device["sysfs_path"]):
            fail("transaction device mismatch")
        if tx["device_identity"] != device["identity_kind"] + "=" + device["identity_value"]:
            fail("transaction device identity mismatch")
        if tx["vg"] != vg["name"] or tx["pool"] != pool["name"]:
            fail("transaction scope name mismatch")
        if (tx.get("pv_uuid") != pv["uuid"] or tx.get("vg_uuid") != vg["uuid"]
                or tx.get("pool_uuid") != pool["uuid"]):
            fail("transaction UUID mismatch")


def cmd_projection_publish(args):
    if len(args) != 3:
        fail()
    config_dir, transaction_path, namespace = args
    if not safe_identifier(namespace):
        fail("namespace malformed")
    identity_path = os.path.join(config_dir, "installation-identity.json")
    key_path = os.path.join(config_dir, "storage", "ownership.key")
    scope_path = os.path.join(config_dir, "storage", "o3k-storage-scope-v1.json")
    payload = load_identity(identity_path)
    secret = load_ownership_key(key_path)
    tx = validate_attempts(os.path.dirname(transaction_path), read_transaction(transaction_path))
    if tx["phase"] != "owned":
        fail("transaction is not owned")
    if (tx["artifact_sha256"] != payload["release_artifact_sha256"]
            or tx["installation_id"] != payload["installation_id"]
            or tx["site_id"] != payload["site_id"]):
        fail("transaction authority mismatch")
    identity_match = re.fullmatch(r"(ID_SERIAL|ID_WWN)=([\x21-\x7e]{1,256})", tx["device_identity"])
    if not identity_match:
        fail("invalid device identity")
    record = {
        "schema": "o3k-storage-scope-v1",
        "transaction_id": tx["transaction_id"],
        "installation_id": payload["installation_id"],
        "site_id": payload["site_id"],
        "release_artifact_sha256": payload["release_artifact_sha256"],
        "device": {
            "path": tx["device"],
            "dev_t": tx["device_dev_t"],
            "sysfs_path": tx["device_sysfs_path"],
            "identity_kind": identity_match.group(1),
            "identity_value": identity_match.group(2),
        },
        "pv": {"name": tx["device"], "uuid": tx["pv_uuid"], "vg_uuid": tx["vg_uuid"]},
        "volume_group": {"name": tx["vg"], "uuid": tx["vg_uuid"], "type": "vg", "pv_count": 1},
        "thin_pool": {"name": tx["pool"], "uuid": tx["pool_uuid"], "vg_uuid": tx["vg_uuid"], "type": "thin-pool"},
        "markers": {
            "storage_scope": "o3k_storage_" + scope_marker(secret, payload["installation_id"], namespace, "storage"),
            "pool_scope": "o3k_pool_" + scope_marker(secret, payload["installation_id"], namespace, "pool"),
            "transaction_tag": "o3k_tx_" + tx["transaction_id"],
            "installation_tag": "o3k_inst_" + hashlib.sha256(payload["installation_id"].encode()).hexdigest(),
        },
        "membership": {"sole_pv": True, "sole_thin_pool": True},
    }
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > 16384:
        fail("scope projection exceeds size bound")
    # If a projection already exists it must validate against this exact state
    # before the atomic publication path is entered.
    try:
        os.lstat(scope_path)
        exists = True
    except FileNotFoundError:
        exists = False
    if exists:
        sys.argv = [sys.argv[0], "projection-validate", scope_path, identity_path,
                    key_path, namespace, tx["vg"], tx["pool"], transaction_path]
        cmd_projection_validate(sys.argv[2:])
        return
    try:
        gid = o3k_gid()
    except SystemExit:
        if not TESTING:
            raise
        gid = EGID
    dir_fd, name, chain = open_parent(scope_path)
    temporary = name + ".tmp-" + os.urandom(12).hex()
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(temporary, flags, 0o600, dir_fd=dir_fd)
        try:
            offset = 0
            while offset < len(encoded):
                offset += os.write(fd, encoded[offset:])
            os.fchmod(fd, 0o640)
            if EUID == 0:
                os.fchown(fd, 0, gid)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            fail("scope projection appeared during publication")
        except FileNotFoundError:
            pass
        os.rename(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
        reopen_parent_matches(scope_path, chain)
    finally:
        try:
            os.stat(temporary, dir_fd=dir_fd, follow_symlinks=False)
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)


def cmd_lvm_rows(args):
    if len(args) != 2:
        fail()
    kind, fields_text = args
    fields = fields_text.split(",")
    raw = sys.stdin.buffer.read()
    value = parse_json(raw, "LVM JSON report")
    if not isinstance(value, dict) or set(value.keys()) != {"report"}:
        fail("malformed LVM report envelope")
    report = value["report"]
    if not isinstance(report, list) or len(report) != 1 or not isinstance(report[0], dict):
        fail("LVM report must contain exactly one report object")
    item = report[0]
    if any(key not in (kind,) for key in item):
        fail("LVM report contains unexpected section")
    rows = item.get(kind, [])
    if not isinstance(rows, list):
        fail("LVM report section is not a list")
    for row in rows:
        if not isinstance(row, dict) or set(row.keys()) != set(fields):
            fail("LVM report row has missing or unexpected fields")
        values = []
        for field in fields:
            value = row[field]
            if not isinstance(value, str):
                fail("LVM report field is not a string")
            if any(char in value for char in "\t\r\n\0\x1f"):
                fail("LVM report field contains a control separator")
            values.append(value)
        if kind == "lv" and fields_text == "lv_name,lv_active":
            if not row["lv_name"] or not safe_identifier(row["lv_name"]):
                fail("LVM lv_active row name malformed")
            if row["lv_active"] not in ("", "active"):
                fail("LVM lv_active value unexpected")
        print("\x1f".join(values))


def select_udev_identity(raw):
    if len(raw) > 1024 * 1024:
        fail("udev metadata exceeds bound")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        fail("udev metadata is not UTF-8")
    if "\x00" in text:
        fail("udev metadata contains NUL")
    serial = None
    wwn = None
    count = 0
    for line in text.split("\n"):
        if line == "":
            continue
        count += 1
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in line):
            fail("udev metadata contains a control character")
        if ":" not in line:
            fail("udev metadata line lacks prefix")
        prefix, rest = line.split(":", 1)
        if prefix not in ("S", "I", "G", "Q", "V", "E") or not rest:
            fail("udev metadata prefix malformed")
        if prefix == "E":
            if "=" not in rest:
                fail("udev E record malformed")
            key, value = rest.split("=", 1)
            if (not re.fullmatch(r"[\x21-\x7e]{1,256}", key)
                    or not re.fullmatch(r"[\x20-\x7e]{1,256}", value)):
                fail("udev E record malformed")
            if key == "ID_SERIAL":
                if serial is not None:
                    fail("duplicate udev ID_SERIAL")
                serial = value
            elif key == "ID_WWN":
                if wwn is not None:
                    fail("duplicate udev ID_WWN")
                wwn = value
    if count == 0 or (serial is None and wwn is None):
        fail("udev identity absent")
    if serial is not None:
        return "ID_SERIAL=" + serial
    return "ID_WWN=" + wwn


def cmd_udev_select(args):
    if len(args) != 0:
        fail()
    raw = sys.stdin.buffer.read(1024 * 1024 + 1)
    print(select_udev_identity(raw))


def cmd_udev_select_file(args):
    if len(args) != 1:
        fail()
    raw = read_small_regular(args[0], 1024 * 1024, require_root=not TESTING)
    print(select_udev_identity(raw))


def assert_no_swap(device, swap_path):
    # Swap usage from a bounded regular /proc/swaps snapshot.
    swap_raw = read_small_regular(
        swap_path, 1024 * 1024, require_root=False, allow_zero_size_virtual=True
    )
    try:
        swap_text = swap_raw.decode("utf-8")
    except UnicodeError:
        fail("swap state malformed")
    lines = swap_text.splitlines()
    if lines and not lines[0].startswith("Filename"):
        fail("swap header malformed")
    for line in lines[1:]:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) < 5:
            fail("swap state malformed")
        if fields[0] == device:
            fail("device is in use by swap")


def assert_no_holders(holders_path):
    # Holder check from the bound sysfs holders directory. Only valid before
    # the installer creates its own LVM objects; an owned thin pool has its
    # own expected device-mapper holders.
    try:
        info = os.lstat(holders_path)
    except OSError:
        fail("device holders unavailable")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        fail("device holders path malformed")
    try:
        fd, _ = open_directory(holders_path)
    except SystemExit:
        fail("device holders unavailable")
    try:
        if os.listdir(fd):
            fail("device has a holder")
    finally:
        os.close(fd)


def cmd_device_swap(args):
    if len(args) != 2:
        fail()
    device, swap_path = args
    if not safe_absolute_path(swap_path):
        fail("device observation paths malformed")
    assert_no_swap(device, swap_path)


def cmd_device_unclaimed(args):
    if len(args) != 4:
        fail()
    device, sysfs_path, swap_path, holders_path = args
    if not safe_absolute_path(sysfs_path) or not safe_absolute_path(swap_path) or not safe_absolute_path(holders_path):
        fail("device observation paths malformed")
    assert_no_swap(device, swap_path)
    assert_no_holders(holders_path)


_LIBC = None
_RENAME_NOREPLACE = 1
_RENAMEAT2_SYSCALLS = {
    "x86_64": 316,
    "aarch64": 276,
    "riscv64": 276,
    "armv7l": 382,
    "armv6l": 382,
    "i386": 353,
    "i686": 353,
    "ppc64": 357,
    "ppc64le": 357,
    "s390x": 347,
}


def _renameat2_noreplace(dir_fd, old_name, new_name):
    # Atomic publication must consume the temporary name in one step. A
    # hard-link plus unlink sequence has an observable crash window where both
    # names are linked (st_nlink == 2), which the single-link posture rejects.
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
    libc = _LIBC
    old_bytes = os.fsencode(old_name)
    new_bytes = os.fsencode(new_name)
    fn = getattr(libc, "renameat2", None)
    if fn is not None:
        fn.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
            ctypes.c_uint,
        ]
        fn.restype = ctypes.c_int
        result = fn(dir_fd, old_bytes, dir_fd, new_bytes, _RENAME_NOREPLACE)
    else:
        number = _RENAMEAT2_SYSCALLS.get(platform.machine())
        if number is None:
            fail("atomic no-replace audit publication is unsupported")
        fn = libc.syscall
        fn.argtypes = [
            ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
            ctypes.c_char_p, ctypes.c_uint,
        ]
        fn.restype = ctypes.c_long
        result = fn(number, dir_fd, old_bytes, dir_fd, new_bytes, _RENAME_NOREPLACE)
    if result == 0:
        return
    error = ctypes.get_errno()
    if error in (errno.EEXIST, errno.ENOTEMPTY):
        raise FileExistsError(error, os.strerror(error), new_name)
    if error in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        fail("atomic no-replace audit publication is unsupported")
    raise OSError(error, os.strerror(error), old_name, None, new_name)


def _rebuild_audit_hook_marker_once(mode):
    if not mode.endswith("-once"):
        return True
    marker = os.environ.get("O3K_REBUILD_AUDIT_HOOK_MARKER", "")
    if not marker:
        fail("rebuild audit hook marker missing")
    try:
        marker_fd = os.open(
            marker,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
    except FileExistsError:
        return False
    except OSError:
        fail("rebuild audit hook marker failed")
    try:
        os.write(marker_fd, b"1\n")
        os.fsync(marker_fd)
    finally:
        os.close(marker_fd)
    return True


def _rebuild_audit_hook(record, stage="before-publish"):
    # Test-only publication-boundary fault injection. Guarded by TESTING so it
    # is unreachable outside the isolated test seam.
    hook = os.environ.get("O3K_REBUILD_AUDIT_HOOK", "")
    if not TESTING or not hook:
        return
    mode, _, selector = hook.partition(":")
    if selector and selector != "*" and selector not in (record.get("result"), record.get("phase")):
        return
    before_modes = ("leave-temp-once", "leave-temp-always", "fail-once", "fail-always")
    after_modes = (
        "leave-final-once", "leave-final-always",
        "fail-final-once", "fail-final-always",
    )
    if stage == "before-publish":
        if mode not in before_modes:
            if mode not in after_modes:
                fail("unknown rebuild audit test hook")
            return
        if not _rebuild_audit_hook_marker_once(mode):
            return
        if mode in ("leave-temp-once", "leave-temp-always"):
            # Simulate an abrupt interruption after the complete temporary
            # record is durable but before atomic no-replace rename; only the
            # ignored temp file remains and there is never a truncated final.
            os._exit(99)
        fail("injected audit publication failure")
    if stage == "after-publish":
        if mode not in after_modes:
            if mode not in before_modes:
                fail("unknown rebuild audit test hook")
            return
        if not _rebuild_audit_hook_marker_once(mode):
            return
        if mode in ("leave-final-once", "leave-final-always"):
            # Simulate an abrupt interruption immediately after the atomic
            # no-replace rename: only the complete single-link final exists and
            # the temporary name is already gone.
            os._exit(99)
        fail("injected audit publication failure after atomic publish")
    fail("unknown rebuild audit test hook stage")


def _validate_rebuild_audit_record(record, expected_transaction_id):
    keys = {
        "schema", "payload_digest", "actor", "timestamp", "result", "phase",
        "operation", "transaction_id", "device", "pv_uuid", "vg_uuid",
        "pool_uuid", "volume_group", "thin_pool", "reason", "expiry_unix",
    }
    if not isinstance(record, dict) or set(record.keys()) != keys:
        fail("audit record has missing or unexpected fields")
    if record["schema"] != "o3k-disposable-rebuild-audit-v1":
        fail("audit record schema mismatch")
    if record["operation"] != "o3k-disposable-rebuild-v1":
        fail("audit record operation mismatch")
    if not isinstance(record["transaction_id"], str) or not HEX64.fullmatch(record["transaction_id"]):
        fail("audit record transaction id malformed")
    if record["transaction_id"] != expected_transaction_id:
        fail("audit record transaction mismatch")
    if not isinstance(record["payload_digest"], str) or not HEX64.fullmatch(record["payload_digest"]):
        fail("audit record payload digest malformed")
    if record["result"] not in ("started", "completed", "failed"):
        fail("audit record result malformed")
    if (not isinstance(record["phase"], str)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", record["phase"])):
        fail("audit record phase malformed")
    if record["result"] == "started" and record["phase"] != "proof-verified":
        fail("audit record started phase malformed")
    if record["result"] == "completed" and record["phase"] != "objects-removed":
        fail("audit record completed phase malformed")
    if record["result"] == "failed" and record["phase"] in ("proof-verified", "objects-removed"):
        fail("audit record failed phase malformed")
    for key, max_len in (("actor", 256), ("timestamp", 128)):
        value = record[key]
        if (not isinstance(value, str) or not (1 <= len(value) <= max_len)
                or any(not (0x20 <= ord(char) <= 0x7e) for char in value)):
            fail(f"audit record {key} malformed")
    device = record["device"]
    if (not isinstance(device, dict)
            or set(device.keys()) != {"path", "dev_t", "sysfs_path", "identity_kind", "identity_value"}):
        fail("audit record device malformed")
    if (not isinstance(device["path"], str) or not DEVICE_RE.fullmatch(device["path"])
            or ".." in device["path"]):
        fail("audit record device path malformed")
    if not isinstance(device["dev_t"], str) or not re.fullmatch(r"[0-9]+:[0-9]+", device["dev_t"]):
        fail("audit record device dev_t malformed")
    if (not isinstance(device["sysfs_path"], str) or not SYSFS_RE.fullmatch(device["sysfs_path"])
            or any(part in ("", ".", "..") for part in device["sysfs_path"].split("/")[2:])):
        fail("audit record device sysfs malformed")
    if device["identity_kind"] not in ("ID_SERIAL", "ID_WWN"):
        fail("audit record device identity kind malformed")
    if (not isinstance(device["identity_value"], str)
            or not re.fullmatch(r"[\x21-\x7e]{1,256}", device["identity_value"])):
        fail("audit record device identity value malformed")
    for key in ("pv_uuid", "vg_uuid", "pool_uuid"):
        if not isinstance(record[key], str) or not UUID_RE.fullmatch(record[key]):
            fail(f"audit record {key} malformed")
    if (not safe_identifier(record["volume_group"]) or not safe_identifier(record["thin_pool"])
            or record["volume_group"] == record["thin_pool"]):
        fail("audit record scope names malformed")
    if (not isinstance(record["reason"], str)
            or not re.fullmatch(r"[A-Za-z0-9 .,:;()/_+-]{1,512}", record["reason"])):
        fail("audit record reason malformed")
    expiry = record["expiry_unix"]
    if isinstance(expiry, bool) or not isinstance(expiry, int) or expiry <= 0 or expiry > 999999999999:
        fail("audit record expiry malformed")


def cmd_rebuild_audit(args):
    if len(args) != 3:
        fail()
    tx_dir, name, record_json = args
    name_match = re.fullmatch(
        r"rebuild-audit-([0-9a-f]{64})-([0-9]+)-([0-9]+)-([0-9]+)\.json",
        name,
    )
    if not name_match:
        fail("audit record name malformed")
    record = parse_json(record_json.encode("utf-8"), "audit record")
    if not isinstance(record, dict) or record.get("schema") != "o3k-disposable-rebuild-audit-v1":
        fail("audit record schema mismatch")
    _validate_rebuild_audit_record(record, name_match.group(1))
    if TESTING:
        fail_mode = os.environ.get("O3K_REBUILD_AUDIT_FAIL", "0")
        if fail_mode == "1" or fail_mode in (record.get("result"), record.get("phase")):
            fail("injected audit write failure")
    encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > 16384:
        fail("audit record exceeds bound")
    dir_fd, chain = open_directory(tx_dir, require_mode=0o700)
    temporary = ".o3k-rebuild-audit-tmp-" + os.urandom(12).hex()
    try:
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            fail("audit record already exists")
        except FileNotFoundError:
            pass
        _write_temp(dir_fd, temporary, encoded, 0o600)
        _rebuild_audit_hook(record)
        check_fd, current_chain = open_directory(tx_dir, require_mode=0o700)
        os.close(check_fd)
        if current_chain != chain:
            fail("transaction directory changed before audit publication")
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            fail("audit record appeared during publication")
        except FileNotFoundError:
            pass
        try:
            _renameat2_noreplace(dir_fd, temporary, name)
        except FileExistsError:
            fail("audit record already exists")
        except OSError:
            fail("audit record publication failed")
        # The rename atomically consumed `temporary`, so there is no interval
        # where both names are linked.
        _rebuild_audit_hook(record, "after-publish")
        os.fsync(dir_fd)
        fd, new_chain = open_directory(tx_dir, require_mode=0o700)
        os.close(fd)
        if new_chain != chain:
            fail("transaction directory changed during audit write")
        read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384)
    finally:
        try:
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        os.close(dir_fd)
    return 0


def cmd_rebuild_audit_state(args):
    if len(args) != 2:
        fail()
    tx_dir, transaction_id = args
    if not HEX64.fullmatch(transaction_id):
        fail("audit transaction id malformed")
    names, chain = list_transaction_dir(tx_dir)
    records = []
    for name in names:
        if re.fullmatch(r"\.o3k-rebuild-audit-tmp-[0-9a-f]{24}", name):
            continue
        if name.startswith("rebuild-audit") or name.endswith(".json"):
            match = re.fullmatch(
                r"rebuild-audit-([0-9a-f]{64})-([0-9]+)-([0-9]+)-([0-9]+)\.json",
                name,
            )
            if not match:
                fail("audit record name malformed")
            if match.group(1) != transaction_id:
                fail("audit record transaction mismatch")
            raw = read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384)
            record = parse_json(raw, "audit record")
            _validate_rebuild_audit_record(record, transaction_id)
            records.append(record)
    fd, new_chain = open_directory(tx_dir, require_mode=0o700)
    os.close(fd)
    if new_chain != chain:
        fail("transaction directory changed during audit validation")
    started = [record for record in records if record["result"] == "started"]
    completed = [record for record in records if record["result"] == "completed"]
    interrupted = [
        record for record in records
        if record["result"] == "failed" and record["phase"] == "interrupted"
    ]
    failed = [
        record for record in records
        if record["result"] == "failed" and record["phase"] != "interrupted"
    ]
    if len(started) > 1:
        fail("multiple started audit records")
    if len(completed) > 1:
        fail("multiple completed audit records")
    if len(failed) + len(interrupted) > 1:
        fail("multiple terminal failure audit records")
    if completed and (failed or interrupted):
        fail("conflicting terminal audit records")
    if (completed or failed or interrupted) and not started:
        fail("terminal audit record lacks started record")
    if not records:
        print("none")
        return
    if not started:
        fail("audit record sequence is malformed")
    if completed:
        print("completed")
    elif interrupted:
        print("interrupted")
    elif failed:
        print("failed")
    else:
        print("started")

def cmd_tx_write(args):
    if len(args) != 11:
        fail()
    (path, artifact, installation, site_id, transaction_id, device,
     identity, vg, pool, dev_t, sysfs) = args
    if not HEX64.fullmatch(artifact) or not HEX64.fullmatch(transaction_id):
        fail("transaction digest malformed")
    if (not UUID_CANONICAL.fullmatch(installation)
            or not UUID_CANONICAL.fullmatch(site_id)):
        fail("transaction identity malformed")
    if not DEVICE_RE.fullmatch(device) or ".." in device:
        fail("transaction device malformed")
    if not re.fullmatch(r"(ID_SERIAL|ID_WWN)=[\x21-\x7e]{1,256}", identity):
        fail("transaction device identity malformed")
    if not re.fullmatch(r"[0-9]+:[0-9]+", dev_t) or not SYSFS_RE.fullmatch(sysfs):
        fail("transaction device metadata malformed")
    if not safe_identifier(vg) or not safe_identifier(pool) or vg == pool:
        fail("transaction names malformed")
    fields = {
        "artifact_sha256": artifact,
        "installation_id": installation,
        "site_id": site_id,
        "transaction_id": transaction_id,
        "device": device,
        "device_dev_t": dev_t,
        "device_sysfs_path": sysfs,
        "device_identity": identity,
        "vg": vg,
        "pool": pool,
        "phase": "disk-selected",
    }
    parse_transaction_text(format_transaction(fields))
    write_exclusive_atomic(path, format_transaction(fields), 0o600)


def cmd_tx_validate(args):
    if len(args) != 10:
        fail()
    path, artifact, installation, site_id, device, dev_t, sysfs, identity, vg, pool = args
    tx = validate_attempts(os.path.dirname(path), read_transaction(path))
    if (tx["artifact_sha256"] != artifact or tx["installation_id"] != installation
            or tx["site_id"] != site_id or tx["device"] != device
            or tx["device_dev_t"] != dev_t or tx["device_sysfs_path"] != sysfs
            or tx["device_identity"] != identity or tx["vg"] != vg or tx["pool"] != pool):
        fail("transaction binding mismatch")


def cmd_observation_present(args):
    if len(args) != 3:
        fail()
    tx_dir, transaction_id, phase = args
    if not HEX64.fullmatch(transaction_id) or phase not in PHASE_RANK:
        fail()
    validate_attempts(tx_dir, read_transaction(os.path.join(tx_dir, "o3k-storage-transaction")))
    names, _ = list_transaction_dir(tx_dir)
    for name in names:
        match = re.fullmatch(r"attempt-([0-9a-f]{16})\.record", name)
        if not match:
            continue
        fields = parse_attempt_text(
            read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384),
            "record",
            match.group(1),
        )
        if (fields["transaction_id"] == transaction_id
                and fields["phase"] == phase and "observed" in fields):
            return 0
    raise SystemExit(1)


def cmd_tx_fields(args):
    if len(args) != 1:
        fail()
    tx = validate_attempts(os.path.dirname(args[0]), read_transaction(args[0]))
    for key in TX_FIELDS:
        if key in tx:
            print(f"{key}={tx[key]}")


def cmd_intent_status(args):
    if len(args) != 5:
        fail()
    tx_dir, transaction_id, phase, operation, target = args
    if not HEX64.fullmatch(transaction_id):
        fail("intent transaction id malformed")
    if phase not in PHASE_RANK or phase == "disk-selected":
        fail("intent phase malformed")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", operation):
        fail("intent operation malformed")
    if (not target or len(target) > 512
            or any(not (0x21 <= ord(char) <= 0x7e) for char in target)):
        fail("intent target malformed")
    tx = validate_attempts(tx_dir, read_transaction(os.path.join(tx_dir, "o3k-storage-transaction")))
    if tx["transaction_id"] != transaction_id:
        fail("intent transaction identity mismatch")
    names, _ = list_transaction_dir(tx_dir)
    for name in names:
        match = re.fullmatch(r"attempt-([0-9a-f]{16})\.intent", name)
        if not match:
            continue
        fields = parse_attempt_text(
            read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384),
            "intent",
            match.group(1),
        )
        if (fields["transaction_id"] == transaction_id
                and fields["phase"] == phase
                and fields["operation"] == operation
                and fields["target"] == target):
            print("present")
            return
    print("none")


def cmd_teardown_status(args):
    if len(args) != 5:
        fail()
    tx_dir, transaction_id, phase, operation, target = args
    if not HEX64.fullmatch(transaction_id):
        fail("teardown transaction id malformed")
    if phase not in PHASE_RANK or phase == "disk-selected":
        fail("teardown phase malformed")
    if operation not in ("vg-deactivate", "vg-remove", "pv-remove"):
        fail("teardown operation malformed")
    if phase not in OBSERVED_OPERATION_PHASES[operation]:
        fail("teardown phase is not allowed for operation")
    if (not target or len(target) > 512
            or any(not (0x21 <= ord(char) <= 0x7e) for char in target)):
        fail("teardown target malformed")
    tx = validate_attempts(tx_dir, read_transaction(os.path.join(tx_dir, "o3k-storage-transaction")))
    if tx["transaction_id"] != transaction_id:
        fail("teardown transaction identity mismatch")
    names, _ = list_transaction_dir(tx_dir)
    intents = {}
    records = {}
    for name in names:
        match = re.fullmatch(r"attempt-([0-9a-f]{16})\.(intent|record)", name)
        if not match:
            continue
        attempt_id, kind = match.groups()
        fields = parse_attempt_text(
            read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384),
            kind,
            attempt_id,
        )
        if kind == "intent":
            intents[attempt_id] = fields
        else:
            records[attempt_id] = fields
    matching = [
        (int(fields["seq"]), attempt_id, fields)
        for attempt_id, fields in intents.items()
        if fields["transaction_id"] == transaction_id
        and fields["phase"] == phase
        and fields["operation"] == operation
        and fields["target"] == target
    ]
    if not matching:
        print("none")
        return
    _, latest_id, latest = max(matching, key=lambda item: item[0])
    if latest_id in records:
        print(f"completed {latest_id} {latest['seq']}")
    else:
        print(f"pending {latest_id} {latest['seq']}")


def cmd_attempt_begin(args):
    if len(args) != 6:
        fail()
    tx_dir, transaction_id, operation, target, next_phase, allowed_phase = args
    if not HEX64.fullmatch(transaction_id):
        fail("transaction id malformed")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", operation):
        fail("operation malformed")
    if not target or len(target) > 512 or any(not (0x21 <= ord(char) <= 0x7e) for char in target):
        fail("target malformed")
    if next_phase not in PHASE_RANK or next_phase == "disk-selected" or allowed_phase not in PHASE_RANK:
        fail("attempt phase malformed")
    tx_path = os.path.join(tx_dir, "o3k-storage-transaction")
    tx = validate_attempts(tx_dir, read_transaction(tx_path))
    if tx["transaction_id"] != transaction_id:
        fail("attempt transaction identity mismatch")
    current_rank = PHASE_RANK[tx["phase"]]
    next_rank = PHASE_RANK[next_phase]
    if next_rank != PHASE_RANK[allowed_phase]:
        fail("attempt phase expectation mismatch")
    if not (next_rank == current_rank or next_rank == current_rank + 1):
        fail("attempt phase skips or regresses")
    if operation in OBSERVED_OPERATION_PHASES:
        if next_phase not in OBSERVED_OPERATION_PHASES[operation]:
            fail("attempt observation phase is not allowed for operation")
        if operation in ("vg-deactivate", "vg-remove", "pv-remove") and next_rank != current_rank:
            fail("teardown attempt cannot advance transaction phase")
    names, _ = list_transaction_dir(tx_dir)
    max_seq = 0
    for name in names:
        match = re.fullmatch(r"attempt-[0-9a-f]{16}\.(intent|record)", name)
        if not match:
            continue
        raw = read_controlled(os.path.join(tx_dir, name), 0o600, 2, 16384)
        fields = parse_attempt_text(raw, match.group(1), name.split("-")[1].split(".")[0])
        max_seq = max(max_seq, int(fields["seq"]))
    attempt_id = os.urandom(8).hex()
    while any(f"attempt-{attempt_id}.{kind}" in names for kind in ("intent", "record")):
        attempt_id = os.urandom(8).hex()
    fields = {
        "transaction_id": transaction_id,
        "attempt_id": attempt_id,
        "seq": str(max_seq + 1),
        "operation": operation,
        "target": target,
        "phase": next_phase,
    }
    write_exclusive_atomic(os.path.join(tx_dir, f"attempt-{attempt_id}.intent"), format_intent(fields), 0o600)
    print(attempt_id)


def cmd_attempt_record(args):
    if len(args) != 6:
        fail()
    tx_dir, attempt_id, transaction_id, phase, result_key, result_value = args
    if not HEX16.fullmatch(attempt_id) or not HEX64.fullmatch(transaction_id):
        fail("attempt identity malformed")
    if phase not in PHASE_RANK or phase == "disk-selected":
        fail("attempt phase malformed")
    if result_key not in ("pv_uuid", "vg_uuid", "pool_uuid", "observed"):
        fail("attempt result key malformed")
    if result_key == "observed":
        if (not result_value or len(result_value) > 512
                or any(not (0x20 <= ord(char) <= 0x7e) for char in result_value)):
            fail("attempt observation malformed")
    elif not UUID_RE.fullmatch(result_value):
        fail("attempt UUID malformed")
    tx_path = os.path.join(tx_dir, "o3k-storage-transaction")
    tx = validate_attempts(tx_dir, read_transaction(tx_path))
    if tx["transaction_id"] != transaction_id:
        fail("attempt transaction identity mismatch")
    intent_path = os.path.join(tx_dir, f"attempt-{attempt_id}.intent")
    record_path = os.path.join(tx_dir, f"attempt-{attempt_id}.record")
    try:
        os.lstat(record_path)
        fail("attempt record already exists")
    except FileNotFoundError:
        pass
    intent = parse_attempt_text(read_controlled(intent_path, 0o600, 2, 16384), "intent", attempt_id)
    if (intent["transaction_id"] != transaction_id or intent["phase"] != phase):
        fail("attempt record does not match intent")
    if result_key == "observed":
        allowed_phases = OBSERVED_OPERATION_PHASES.get(intent["operation"])
        if allowed_phases is None or phase not in allowed_phases:
            fail("attempt observation lacks matching operation")
    else:
        if result_key == "pv_uuid" and phase != "pv-created":
            fail("attempt result kind does not match phase")
        if result_key == "vg_uuid" and phase != "vg-created":
            fail("attempt result kind does not match phase")
        if result_key == "pool_uuid" and phase != "pool-created":
            fail("attempt result kind does not match phase")
    fields = {
        "transaction_id": transaction_id,
        "attempt_id": attempt_id,
        "seq": intent["seq"],
        "phase": phase,
        result_key: result_value,
    }
    write_exclusive_atomic(record_path, format_record(fields), 0o600)


def cmd_tx_update(args):
    if len(args) not in (3, 5):
        fail()
    path, phase, attempt_id = args[:3]
    key = value = None
    if len(args) == 5:
        key, value = args[3], args[4]
    if phase not in PHASE_RANK or phase == "disk-selected":
        fail("transaction phase malformed")
    if not HEX16.fullmatch(attempt_id):
        fail("attempt id malformed")
    tx_dir = os.path.dirname(path)
    tx = read_transaction(path)
    validate_attempts(tx_dir, tx, pending_attempt=attempt_id, pending_phase=phase)
    record_path = os.path.join(tx_dir, f"attempt-{attempt_id}.record")
    record = parse_attempt_text(read_controlled(record_path, 0o600, 2, 16384), "record", attempt_id)
    if record["transaction_id"] != tx["transaction_id"] or record["phase"] != phase:
        fail("transaction update lacks matching observation record")
    current_rank = PHASE_RANK[tx["phase"]]
    next_rank = PHASE_RANK[phase]
    if not (next_rank == current_rank or next_rank == current_rank + 1):
        fail("transaction phase skips or regresses")
    if key is not None:
        if key not in ("pv_uuid", "vg_uuid", "pool_uuid") or not UUID_RE.fullmatch(value):
            fail("transaction uuid update malformed")
        if record.get(key) != value:
            fail("transaction update lacks matching observation result")
    updated = dict(tx)
    updated["phase"] = phase
    updated["attempt_id"] = attempt_id
    updated["attempt_seq"] = record["seq"]
    if key is not None:
        updated[key] = value
    if next_rank >= 1 and "pv_uuid" not in updated:
        fail("transaction missing pv_uuid")
    if next_rank >= 2 and "vg_uuid" not in updated:
        fail("transaction missing vg_uuid")
    if next_rank >= 3 and "pool_uuid" not in updated:
        fail("transaction missing pool_uuid")
    if next_rank < 2:
        updated.pop("vg_uuid", None)
    if next_rank < 3:
        updated.pop("pool_uuid", None)
    encoded = format_transaction(updated)
    updated_tx = parse_transaction_text(encoded)
    replace_atomic(path, encoded, 0o600)
    validate_attempts(tx_dir, updated_tx)


def cmd_tags_exact(args):
    if len(args) != 6:
        fail()
    raw, kind, tx_tag, inst_tag, scope_tag, require_scope = args
    if kind not in ("vg", "pool") or require_scope not in ("0", "1"):
        fail()
    tags = [] if raw == "" else raw.split(",")
    if any(not tag or not re.fullmatch(r"[A-Za-z0-9_+.-]+", tag) for tag in tags):
        fail("malformed LVM tag list")
    required = {tx_tag, inst_tag}
    allowed = {tx_tag, inst_tag}
    if scope_tag:
        if kind == "vg" and not scope_tag.startswith("o3k_storage_"):
            fail("wrong VG scope marker")
        if kind == "pool" and not scope_tag.startswith("o3k_pool_"):
            fail("wrong pool scope marker")
        allowed.add(scope_tag)
        if require_scope == "1":
            required.add(scope_tag)
    if len(set(tags)) != len(tags):
        fail("duplicate LVM tag")
    if not required.issubset(set(tags)) or not set(tags).issubset(allowed):
        fail("missing, forged, or unexpected LVM tags")


def cmd_ownership_key_validate(args):
    if len(args) != 1:
        fail()
    load_ownership_key(args[0])


def cmd_ownership_key_ensure(args):
    if len(args) != 1:
        fail()
    path = args[0]
    try:
        os.lstat(path)
        exists = True
    except FileNotFoundError:
        exists = False
    if exists:
        load_ownership_key(path)
        return
    secret = secrets.token_hex(32)
    write_exclusive_atomic(path, secret.encode("ascii"), 0o600)
    load_ownership_key(path)


def cmd_ownership_key_value(args):
    if len(args) != 1:
        fail()
    sys.stdout.write(load_ownership_key(args[0]))


def cmd_file_publish(args):
    if len(args) not in (2, 3):
        fail()
    path, mode_text = args[0], args[1]
    replace = len(args) == 3 and args[2] == "replace"
    if len(args) == 3 and not replace:
        fail("file publication mode malformed")
    if mode_text not in ("0600", "0640", "0644"):
        fail("file publication mode malformed")
    mode = int(mode_text, 8)
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384 or b"\x00" in raw:
        fail("published file payload malformed")
    if replace:
        try:
            os.lstat(path)
            exists = True
        except FileNotFoundError:
            exists = False
        if exists:
            replace_atomic(path, raw, mode)
        else:
            write_exclusive_atomic(path, raw, mode)
    else:
        write_exclusive_atomic(path, raw, mode)
    if mode == 0o600:
        read_controlled(path, 0o600, 0, 16384)
    elif mode == 0o640:
        read_controlled(path, 0o640, 0, 16384, gid=o3k_gid())
    else:
        read_controlled(path, 0o644, 0, 16384)


def cmd_trust_anchor_publish(args):
    if len(args) != 2:
        fail()
    path, mode_text = args
    if mode_text != "0644":
        fail("trust anchor publication mode malformed")
    raw = sys.stdin.buffer.read(33)
    if len(raw) != 32:
        fail("trust anchor payload malformed")
    write_exclusive_atomic(path, raw, 0o644)
    read_controlled(path, 0o644, 32, 32)


COMMANDS = {
    "identity-values": cmd_identity_values,
    "scope-digest": cmd_scope_digest,
    "projection-validate": cmd_projection_validate,
    "projection-publish": cmd_projection_publish,
    "lvm-rows": cmd_lvm_rows,
    "udev-select": cmd_udev_select,
    "udev-select-file": cmd_udev_select_file,
    "device-swap": cmd_device_swap,
    "device-unclaimed": cmd_device_unclaimed,
    "rebuild-audit": cmd_rebuild_audit,
    "rebuild-audit-state": cmd_rebuild_audit_state,
    "tx-write": cmd_tx_write,
    "tx-validate": cmd_tx_validate,
    "tx-fields": cmd_tx_fields,
    "observation-present": cmd_observation_present,
    "attempt-begin": cmd_attempt_begin,
    "attempt-record": cmd_attempt_record,
    "intent-status": cmd_intent_status,
    "teardown-status": cmd_teardown_status,
    "tx-update": cmd_tx_update,
    "tags-exact": cmd_tags_exact,
    "ownership-key-validate": cmd_ownership_key_validate,
    "ownership-key-ensure": cmd_ownership_key_ensure,
    "ownership-key-value": cmd_ownership_key_value,
    "file-publish": cmd_file_publish,
    "trust-anchor-publish": cmd_trust_anchor_publish,
}

if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
    fail("unknown storage helper command")
COMMANDS[sys.argv[1]](sys.argv[2:])
PY
)"

o3k_storage_py() {
  python3 -c "$O3K_STORAGE_PY_MODULE" "$@"
}

o3k_storage_scope_digest() {
  local identity_file="$1" ownership_key_file="$2" namespace="$3" kind="$4"
  [[ "$kind" == storage || "$kind" == pool ]] || return 2
  o3k_storage_py scope-digest "$identity_file" "$ownership_key_file" "$namespace" "$kind"
}

o3k_storage_o3k_gid() {
  local out rest gid
  out="$(getent group o3k 2>/dev/null)" || return 2
  [[ -n "$out" && "$(printf '%s\n' "$out" | wc -l)" == 1 ]] || return 2
  rest="${out#*:}"
  gid="${rest#*:}"
  gid="${gid%%:*}"
  [[ "$gid" =~ ^[0-9]+$ ]] || return 2
  printf '%s' "$gid"
}

o3k_storage_identity_values() {
  local identity_file="$1"
  o3k_storage_py identity-values "$identity_file"
}

o3k_storage_device_dev_t() {
  local device="$1"
  python3 - "$device" <<'PY'
import os, stat, sys
try:
    info = os.stat(sys.argv[1], follow_symlinks=False)
except OSError:
    raise SystemExit(2)
if not stat.S_ISBLK(info.st_mode):
    raise SystemExit(2)
print(f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}")
PY
}

o3k_storage_device_sysfs_path() {
  local dev_t="$1" resolved
  resolved="$(readlink -f -- "/sys/dev/block/${dev_t}" 2>/dev/null)" || return 2
  [[ "$resolved" =~ ^/sys/[A-Za-z0-9._/+:@-]+$ && "$resolved" != */../* && "$resolved" != */.. ]] || return 2
  printf '%s' "$resolved"
}

o3k_storage_udev_data_path() {
  local dev_t="$1"
  [[ "$dev_t" =~ ^[0-9]+:[0-9]+$ ]] || return 2
  printf '/run/udev/data/b%s' "$dev_t"
}

o3k_storage_device_identity_value() {
  local device="$1" dev_t udev_path
  dev_t="$(o3k_storage_device_dev_t "$device")" || return 2
  udev_path="$(o3k_storage_udev_data_path "$dev_t")" || return 2
  o3k_storage_py udev-select-file "$udev_path"
}

# Test seams isolate /proc/swaps and sysfs holder fixtures; production always
# uses the fixed kernel observation paths.
o3k_storage_swap_path() {
  printf '%s' /proc/swaps
}

o3k_storage_device_holders_path() {
  local sysfs_path="$1"
  [[ "$sysfs_path" =~ ^/sys/[A-Za-z0-9._/+:@-]+$ ]] || return 2
  printf '%s/holders' "$sysfs_path"
}

o3k_check_device_unclaimed() {
  local device="$1"
  local dev_t sysfs_path
  dev_t="$(o3k_storage_device_dev_t "$device")" || return 2
  sysfs_path="$(o3k_storage_device_sysfs_path "$dev_t")" || return 2
  local swap_path holders_path
  swap_path="$(o3k_storage_swap_path)" || return 2
  holders_path="$(o3k_storage_device_holders_path "$sysfs_path")" || return 2
  o3k_storage_py device-unclaimed "$device" "$sysfs_path" "$swap_path" "$holders_path" || return 2
}

# Re-prove the exact bound whole-disk identity before every mutation and
# continuation. A reusable /dev path alone is never device identity. Swap use
# is always rejected; holders are rejected only by the unclaimed raw-disk check
# because an owned thin pool legitimately has its own device-mapper holders.
o3k_verify_storage_device_binding() {
  local device="$1" dev_t="$2" sysfs_path="$3" identity="$4"
  [[ "$device" =~ ^/dev/[A-Za-z0-9._/+:-]+$ && "$device" != */../* && "$device" != */.. ]] || return 2
  [[ "$(readlink -f -- "$device" 2>/dev/null)" == "$device" ]] || return 2
  o3k_storage_is_block_device "$device" || return 2
  [[ "$(o3k_storage_device_dev_t "$device")" == "$dev_t" ]] || return 2
  [[ "$(o3k_storage_device_sysfs_path "$dev_t")" == "$sysfs_path" ]] || return 2
  if ! o3k_storage_testing_mode; then
    [[ -d "$sysfs_path" && ! -L "$sysfs_path" ]] || return 2
  fi
  local swap_path
  swap_path="$(o3k_storage_swap_path)" || return 2
  o3k_storage_py device-swap "$device" "$swap_path" || return 2
  [[ "$(o3k_storage_device_identity_value "$device")" == "$identity" ]] || return 2
}

o3k_storage_scope_projection_validate() {
  local path="$1" identity="$2" ownership_key="$3" namespace="$4" vg="$5" pool="$6"
  local transaction="${7:-}"
  if [[ -n "$transaction" ]]; then
    o3k_storage_py projection-validate "$path" "$identity" "$ownership_key" \
      "$namespace" "$vg" "$pool" "$transaction"
  else
    o3k_storage_py projection-validate "$path" "$identity" "$ownership_key" \
      "$namespace" "$vg" "$pool"
  fi
}

o3k_storage_transaction_field() {
  local path="$1" wanted="$2" output line
  output="$(o3k_storage_py tx-fields "$path")" || return 2
  while IFS= read -r line; do
    if [[ "${line%%=*}" == "$wanted" ]]; then
      [[ "$line" == *=* ]] || return 2
      printf '%s' "${line#*=}"
      return 0
    fi
  done <<<"$output"
  return 2
}

o3k_storage_scope_projection_publish() {
  local config_dir="$1" transaction="$2" namespace="$3"
  local scope_path="$config_dir/storage/o3k-storage-scope-v1.json"
  local identity="$config_dir/installation-identity.json"
  local ownership_key="$config_dir/storage/ownership.key"
  local vg pool
  vg="$(o3k_storage_transaction_field "$transaction" vg)" || return 2
  pool="$(o3k_storage_transaction_field "$transaction" pool)" || return 2
  o3k_storage_py projection-publish "$config_dir" "$transaction" "$namespace" || return 2
  o3k_storage_scope_projection_validate "$scope_path" "$identity" "$ownership_key" \
    "$namespace" "$vg" "$pool" "$transaction"
}

# Read-only LVM fence run before the installer publishes payload, identities,
# ownership records, or service configuration.
o3k_check_lvm_pre_admission() {
  local mode="$1" config_dir="$2" vg="$3" pool="$4" namespace="$5"
  local inventory_rows lv_name lv_attr
  command -v lvs >/dev/null && command -v vgs >/dev/null || {
    echo "LVM inspection tools are required for Early Access storage admission" >&2
    return 2
  }
  inventory_rows="$(o3k_lvm_json_rows lv lv_name,lv_attr --select "vg_name='${vg}'")" || {
    echo "unable to inspect configured storage VG before installer publication" >&2
    return 2
  }
  [[ -n "$inventory_rows" ]] || { echo "configured storage VG has no logical volume" >&2; return 2; }
  if [[ "$mode" == fresh ]]; then
    echo "fresh storage admission cannot adopt a pre-created VG or thin pool; use a blank authorized storage device" >&2
    return 2
  fi
  [[ "$mode" == existing || "$mode" == interrupted ]] || return 2
  while IFS=$'\x1f' read -r lv_name lv_attr; do
    [[ "$lv_name" == "$pool" && "$lv_attr" == t* && "$lv_attr" != *$'\x1f'* ]] || {
      echo "configured storage VG contains foreign or non-thin-pool logical volume" >&2
      return 2
    }
  done <<<"$inventory_rows"
  local identity="$config_dir/installation-identity.json"
  local key="$config_dir/storage/ownership.key"
  local projection="$config_dir/storage/o3k-storage-scope-v1.json"
  local transaction="$config_dir/storage/.transaction/o3k-storage-transaction"
  [[ -f "$identity" && ! -L "$identity" && -f "$key" && ! -L "$key" ]] || {
    echo "existing storage admission lacks authenticated installation identity and ownership key" >&2
    return 2
  }
  [[ -f "$projection" && ! -L "$projection" && -f "$transaction" && ! -L "$transaction" ]] || {
    echo "existing storage admission lacks a published scope projection and owned transaction" >&2
    return 2
  }
  o3k_storage_scope_projection_validate "$projection" "$identity" "$key" \
    "$namespace" "$vg" "$pool" "$transaction" || {
    echo "existing storage scope projection is malformed, mismatched, or unowned" >&2
    return 2
  }
  local tx_output tx_fields=() field value
  local transaction_id="" installation_id="" tx_device=""
  tx_output="$(o3k_storage_py tx-fields "$transaction")" || return 2
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      device) tx_device="${field#*=}" ;;
    esac
  done <<<"$tx_output"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && -n "$tx_device" ]] || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local scope_markers vg_scope_tag pool_scope_tag
  scope_markers="$(o3k_storage_scope_markers "$config_dir" "$namespace")" || return 2
  vg_scope_tag="${scope_markers%%$'\n'*}"
  pool_scope_tag="${scope_markers##*$'\n'}"
  [[ "$vg_scope_tag" == "o3k_storage_$(o3k_storage_scope_digest "$identity" "$key" "$namespace" storage)" ]] || return 2
  [[ "$pool_scope_tag" == "o3k_pool_$(o3k_storage_scope_digest "$identity" "$key" "$namespace" pool)" ]] || return 2
  local vg_tags pool_tags
  vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name='${vg}'")" || {
    echo "unable to inspect configured storage VG ownership markers" >&2
    return 2
  }
  pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name='${vg}' && lv_name='${pool}'")" || {
    echo "unable to inspect configured thin-pool ownership markers" >&2
    return 2
  }
  o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$vg_scope_tag" 1 || {
    echo "configured VG has a conflicting or unverifiable O3K ownership marker" >&2
    return 2
  }
  o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 1 || {
    echo "configured thin pool has a conflicting or unverifiable O3K ownership marker" >&2
    return 2
  }
  o3k_storage_transaction_verify "$config_dir/storage/.transaction" "$tx_device" "$vg" "$pool" 1 || {
    echo "existing storage live device, UUID, membership, or marker proof failed" >&2
    return 2
  }
}

o3k_valid_lvm_uuid() {
  [[ "${1:-}" =~ ^[A-Za-z0-9!#]{6}(-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}$ ]]
}

o3k_lvm_report() {
  "$@" 2>/dev/null
}

o3k_lvm_optional_value() {
  local output="$1"
  output="${output#"${output%%[![:space:]]*}"}"
  output="${output%"${output##*[![:space:]]}"}"
  [[ -z "$output" || ( "$output" != *[[:space:]]* && "$output" =~ ^[A-Za-z0-9!#-]+$ ) ]] || return 2
  printf '%s' "$output"
}

o3k_lvm_single_device_path() {
  local output="$1"
  output="${output#"${output%%[![:space:]]*}"}"
  output="${output%"${output##*[![:space:]]}"}"
  [[ "$output" =~ ^/dev/[A-Za-z0-9._/+:-]+$ && "$output" != */..* ]] || return 2
  printf '%s' "$output"
}

o3k_lvm_json_rows() {
  local kind="$1" fields="$2"
  shift 2
  local program
  case "$kind" in
    pv) program=pvs ;;
    vg) program=vgs ;;
    lv) program=lvs ;;
    *) return 2 ;;
  esac
  [[ "$fields" =~ ^[a-z_]+(,[a-z_]+)*$ ]] || return 2
  local output
  output="$("$program" --readonly --reportformat json --units b --nosuffix \
    --options "$fields" "$@" 2>/dev/null)" || return 2
  o3k_storage_py lvm-rows "$kind" "$fields" <<<"$output"
}

o3k_lvm_activation_rows() {
  local vg="$1" output
  [[ "$vg" =~ ^[A-Za-z0-9_.-]{1,128}$ ]] || return 2
  # Real LVM 2.03.16 reports lv_active as "unknown" when invoked with
  # --readonly (for both active and inactive LVs). This query is still strictly
  # observation-only and does not mutate metadata, so omit --readonly to get
  # the real activation state. Verified locally with lvs JSON on a loopback VG:
  # active => "active", inactive => "".
  output="$(lvs --reportformat json --units b --nosuffix \
    --options lv_name,lv_active --select "vg_name=${vg}" 2>/dev/null)" || return 2
  o3k_storage_py lvm-rows lv lv_name,lv_active <<<"$output"
}

o3k_storage_tags_exact() {
  local tags="$1" object_kind="$2" transaction_tag="$3" installation_tag="$4" scope_tag="${5:-}" require_scope="${6:-0}"
  o3k_storage_py tags-exact "$tags" "$object_kind" "$transaction_tag" "$installation_tag" "$scope_tag" "$require_scope"
}

o3k_storage_command_empty() {
  local output
  output="$("$@" 2>/dev/null)" || return 2
  [[ -z "${output//[[:space:]]/}" ]]
}

o3k_storage_findmnt_empty() {
  local output rc
  if output="$(findmnt -rn -S "$1" -o TARGET 2>/dev/null)"; then
    [[ -z "${output//[[:space:]]/}" ]]
  else
    rc=$?
    [[ "$rc" == 1 && -z "${output//[[:space:]]/}" ]]
  fi
}

o3k_storage_blkid_empty() {
  local output rc
  if output="$(blkid --probe --output export -- "$1" 2>/dev/null)"; then
    return 2
  else
    rc=$?
    [[ "$rc" == 2 && -z "${output//[[:space:]]/}" ]]
  fi
}

o3k_storage_is_block_device() {
  [[ -b "$1" ]]
}

o3k_check_raw_storage_device() {
  local device="$1"
  [[ "$device" =~ ^/dev/[A-Za-z0-9._/-]+$ && "$device" != */..* ]] || return 2
  o3k_storage_is_block_device "$device" || return 2
  local canonical
  canonical="$(readlink -f -- "$device" 2>/dev/null)" || return 2
  o3k_storage_is_block_device "$canonical" || return 2
  local output rc
  output="$(lsblk -nrpo TYPE -- "$canonical" 2>/dev/null)" || return 2
  [[ "$output" == disk ]] || return 2
  output="$(lsblk -nrpo NAME -- "$canonical" 2>/dev/null)" || return 2
  [[ "$output" == "$canonical" ]] || return 2
  o3k_storage_findmnt_empty "$canonical" || return 2
  o3k_storage_command_empty wipefs --no-act --noheadings --output TYPE -- "$canonical" || return 2
  o3k_storage_blkid_empty "$canonical" || return 2
  local pv_rows
  pv_rows="$(o3k_lvm_json_rows pv pv_name --devices "$canonical")" || return 2
  [[ -z "$pv_rows" ]] || return 2
  o3k_storage_device_identity_value "$canonical" >/dev/null || return 2
  o3k_check_device_unclaimed "$canonical" || return 2
  return 0
}

o3k_write_storage_transaction() {
  local path="$1" artifact="$2" installation="$3" transaction_id="$4" device="$5" device_identity="$6" vg="$7" pool="$8"
  local site_id="${9:-}" device_dev_t="${10:-}" device_sysfs_path="${11:-}"
  o3k_storage_py tx-write "$path" "$artifact" "$installation" "$site_id" \
    "$transaction_id" "$device" "$device_identity" "$vg" "$pool" \
    "$device_dev_t" "$device_sysfs_path"
}

o3k_storage_testing_mode() {
  [[ "${O3K_TRANSACTION_TESTING:-0}" == 1 ]]
}

o3k_storage_path_stat() {
  stat -c '%u:%g:%a' "$1" 2>/dev/null
}

o3k_storage_transaction_dir_prepare() {
  local parent="$1" create="${2:-1}"
  [[ "$create" == 0 || "$create" == 1 ]] || return 2
  python3 /dev/fd/3 "$parent" "$create" \
    "${O3K_TRANSACTION_TESTING:-0}" 3<<'PY' || return 2
import os, stat, sys

parent, create = sys.argv[1], sys.argv[2]
testing = sys.argv[3] == "1"
if create not in ("0", "1"):
    raise SystemExit(2)
if (not parent.startswith("/") or parent == "/"
        or any(part in ("", ".", "..") for part in parent.lstrip("/").split("/"))):
    raise SystemExit(2)
euid = os.geteuid()
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def owner_ok(st):
    return st.st_uid in (0, euid) if testing else st.st_uid == 0


fd = os.open("/", O_DIR)
try:
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or not owner_ok(st):
        raise SystemExit(2)
    if not testing and st.st_mode & 0o022:
        raise SystemExit(2)
    for index, part in enumerate(parent.lstrip("/").split("/")):
        try:
            nxt = os.open(part, O_DIR, dir_fd=fd)
        except OSError:
            raise SystemExit(2)
        st = os.fstat(nxt)
        immediate = index == len(parent.lstrip("/").split("/")) - 1
        if not stat.S_ISDIR(st.st_mode) or not owner_ok(st):
            os.close(nxt)
            raise SystemExit(2)
        if st.st_mode & 0o022:
            if not (testing and st.st_mode & 0o1000):
                os.close(nxt)
                raise SystemExit(2)
        os.close(fd)
        fd = nxt
    try:
        current = os.stat(".transaction", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        if create != "1":
            raise SystemExit(2)
        try:
            os.mkdir(".transaction", 0o700, dir_fd=fd)
        except OSError:
            raise SystemExit(2)
        try:
            tx_fd = os.open(".transaction", O_DIR, dir_fd=fd)
        except OSError:
            raise SystemExit(2)
        try:
            st = os.fstat(tx_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise SystemExit(2)
            os.fchmod(tx_fd, 0o700)
            if euid == 0:
                os.fchown(tx_fd, 0, 0)
            os.fsync(tx_fd)
        finally:
            os.close(tx_fd)
        os.fsync(fd)
    else:
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode):
            raise SystemExit(2)
        try:
            tx_fd = os.open(".transaction", O_DIR, dir_fd=fd)
        except OSError:
            raise SystemExit(2)
        try:
            st = os.fstat(tx_fd)
            if (not stat.S_ISDIR(st.st_mode) or not owner_ok(st)
                    or stat.S_IMODE(st.st_mode) != 0o700):
                raise SystemExit(2)
        finally:
            os.close(tx_fd)
finally:
    os.close(fd)
PY
}

o3k_storage_transaction_lock_acquire() {
  local lock="${1:-}" mode="${2:-existing}"
  local dir base
  [[ "$mode" == fresh || "$mode" == existing ]] || return 2
  [[ -n "$lock" ]] || return 2
  dir="$(dirname -- "$lock")" || return 2
  base="$(basename -- "$lock")" || return 2
  [[ "$base" == o3k-storage-transaction.lock ]] || return 2
  [[ "$dir" == */.transaction ]] || return 2
  coproc O3K_STORAGE_LOCK {
    python3 /dev/fd/3 "$dir" "$base" "$mode" \
      "${O3K_TRANSACTION_TESTING:-0}" 3<<'PY' 2>/dev/null
import fcntl, os, stat, sys

dir_path, lock_name, mode, testing = sys.argv[1:5]
testing = testing == "1"
if mode not in ("fresh", "existing"):
    raise SystemExit(2)
if lock_name != "o3k-storage-transaction.lock":
    raise SystemExit(2)
if (not dir_path.startswith("/") or dir_path == "/"
        or any(part in ("", ".", "..") for part in dir_path.lstrip("/").split("/"))):
    raise SystemExit(2)
if dir_path.rsplit("/", 1)[-1] != ".transaction":
    raise SystemExit(2)
euid = os.geteuid()
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def owner_ok(st):
    return st.st_uid in (0, euid) if testing else st.st_uid == 0


def open_chain():
    parts = dir_path.lstrip("/").split("/")
    fd = os.open("/", O_DIR)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or not owner_ok(st):
            raise SystemExit(2)
        if not testing and st.st_mode & 0o022:
            raise SystemExit(2)
        for index, part in enumerate(parts):
            try:
                nxt = os.open(part, O_DIR, dir_fd=fd)
            except OSError:
                raise SystemExit(2)
            st = os.fstat(nxt)
            immediate = index == len(parts) - 1
            if not stat.S_ISDIR(st.st_mode) or not owner_ok(st):
                os.close(nxt)
                raise SystemExit(2)
            if immediate:
                if stat.S_IMODE(st.st_mode) != 0o700:
                    os.close(nxt)
                    raise SystemExit(2)
            elif st.st_mode & 0o022:
                if not (testing and st.st_mode & 0o1000):
                    os.close(nxt)
                    raise SystemExit(2)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


dir_fd = open_chain()
lock_fd = None
try:
    try:
        before = os.stat(lock_name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        if mode != "fresh":
            raise SystemExit(2)
        try:
            create_fd = os.open(
                lock_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError:
            raise SystemExit(2)
        try:
            st = os.fstat(create_fd)
            if not stat.S_ISREG(st.st_mode):
                raise SystemExit(2)
            os.fchmod(create_fd, 0o600)
            if euid == 0:
                os.fchown(create_fd, 0, 0)
            os.fsync(create_fd)
        finally:
            os.close(create_fd)
        os.fsync(dir_fd)
        before = os.stat(lock_name, dir_fd=dir_fd, follow_symlinks=False)
    if (stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o600
            or not owner_ok(before)):
        raise SystemExit(2)
    try:
        lock_fd = os.open(
            lock_name,
            os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
    except OSError:
        raise SystemExit(2)
    after = os.fstat(lock_fd)
    if (after.st_dev != before.st_dev or after.st_ino != before.st_ino
            or not stat.S_ISREG(after.st_mode) or after.st_nlink != 1
            or stat.S_IMODE(after.st_mode) != 0o600
            or not owner_ok(after)):
        raise SystemExit(2)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.stdout.write("3\n")
        sys.stdout.flush()
        raise SystemExit(0)
    except OSError:
        raise SystemExit(2)
    sys.stdout.write("0\n")
    sys.stdout.flush()
    while True:
        line = sys.stdin.readline()
        if line == "" or line.strip() == "release":
            break
finally:
    if lock_fd is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)
    os.close(dir_fd)
PY
  }
  O3K_STORAGE_LOCK_OUT="${O3K_STORAGE_LOCK[0]}"
  O3K_STORAGE_LOCK_IN="${O3K_STORAGE_LOCK[1]}"
  O3K_STORAGE_LOCK_PID="$O3K_STORAGE_LOCK_PID"
  local status=""
  IFS= read -r status <&"${O3K_STORAGE_LOCK_OUT}" || status=2
  if [[ "$status" != 0 ]]; then
    if [[ -n "${O3K_STORAGE_LOCK_IN:-}" ]]; then
      exec {O3K_STORAGE_LOCK_IN}>&- 2>/dev/null || true
    fi
    if [[ -n "${O3K_STORAGE_LOCK_OUT:-}" ]]; then
      exec {O3K_STORAGE_LOCK_OUT}<&- 2>/dev/null || true
    fi
    local pid="${O3K_STORAGE_LOCK_PID:-}"
    if [[ -n "$pid" ]]; then wait "$pid" 2>/dev/null || true; fi
    unset O3K_STORAGE_LOCK_OUT O3K_STORAGE_LOCK_IN O3K_STORAGE_LOCK_PID
    [[ "$status" == 3 ]] && return 3
    return 2
  fi
  return 0
}

o3k_storage_transaction_release() {
  local fd_var fd
  if [[ -n "${O3K_STORAGE_LOCK_IN:-}" ]]; then
    printf 'release\n' >&"${O3K_STORAGE_LOCK_IN}" 2>/dev/null || true
  fi
  if [[ -n "${O3K_STORAGE_LOCK_PID:-}" ]]; then
    wait "${O3K_STORAGE_LOCK_PID}" 2>/dev/null || true
  fi
  for fd_var in O3K_STORAGE_LOCK_IN O3K_STORAGE_LOCK_OUT; do
    eval "fd=\${${fd_var}:-}"
    if [[ -n "$fd" ]]; then
      eval "exec ${fd}>&-" 2>/dev/null || true
    fi
  done
  unset O3K_STORAGE_LOCK_OUT O3K_STORAGE_LOCK_IN O3K_STORAGE_LOCK_PID
}

o3k_validate_storage_transaction() {
  local path="$1" artifact="$2" installation="$3" site_id="$4" device="$5"
  local device_dev_t="${6:-}" device_sysfs_path="${7:-}" device_identity="${8:-}" vg="${9:-}" pool="${10:-}"
  o3k_storage_py tx-validate "$path" "$artifact" "$installation" "$site_id" \
    "$device" "$device_dev_t" "$device_sysfs_path" "$device_identity" "$vg" "$pool"
}

o3k_update_storage_transaction() {
  local path="$1" phase="$2" attempt_id="${3:-}" key="${4:-}" value="${5:-}"
  if [[ -n "$key" ]]; then
    o3k_storage_py tx-update "$path" "$phase" "$attempt_id" "$key" "$value"
  else
    o3k_storage_py tx-update "$path" "$phase" "$attempt_id"
  fi
}

o3k_storage_transaction_set_attempt_seq() {
  # Retained for compatibility: attempt sequence numbers are derived from the
  # durable intent/record chain and never upserted separately.
  local path="$1" seq="$2"
  [[ "$seq" =~ ^[1-9][0-9]*$ && -f "$path" && ! -L "$path" ]] || return 2
  return 0
}

o3k_storage_attempt_begin() {
  local dir="$1" transaction_id="$2" operation="$3" target="$4" next_phase="$5" allowed_phase="${6:-$5}"
  o3k_storage_py attempt-begin "$dir" "$transaction_id" "$operation" "$target" "$next_phase" "$allowed_phase"
}

o3k_storage_attempt_record() {
  local dir="$1" attempt_id="$2" transaction_id="$3" phase="$4" result_key="$5" result_value="$6"
  o3k_storage_py attempt-record "$dir" "$attempt_id" "$transaction_id" "$phase" "$result_key" "$result_value"
}

o3k_storage_attempts_validate() {
  local dir="$1" transaction_id="$2" current_phase="$3"
  local output
  output="$(o3k_storage_py tx-fields "$dir/o3k-storage-transaction")" || return 2
  local field tx_id="" phase=""
  while IFS= read -r field; do
    case "${field%%=*}" in
      transaction_id) tx_id="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
    esac
  done <<<"$output"
  [[ "$tx_id" == "$transaction_id" && "$phase" == "$current_phase" ]] || return 2
}

o3k_check_storage_admission() {
  local mode="$1" root="$2" vg="$3" pool="$4" namespace="$5" path
  local projection="$root/storage/o3k-storage-scope-v1.json"
  local transaction="$root/storage/.transaction/o3k-storage-transaction"
  local identity="$root/installation-identity.json"
  local local_key="$root/installation-local.key"
  local key="$root/storage/ownership.key"
  local env="$root/storage/o3k-storage.env"
  local ledger="$root/.o3k-config-files"
  if [[ "$mode" == fresh ]]; then
    for path in "$identity" "$local_key" "$key" "$env" "$projection" \
      "$root/storage/.transaction"; do
      [[ -e "$path" || -L "$path" ]] && { echo "pre-existing storage identity transaction blocks fresh admission: $path" >&2; return 2; }
    done
    return 0
  fi
  [[ "$mode" == existing || "$mode" == interrupted ]] || return 2
  local require_ledger=1
  if [[ "$mode" == existing ]]; then
    for path in "$identity" "$local_key" "$key" "$env" "$ledger"; do
      [[ -f "$path" && ! -L "$path" ]] || { echo "incomplete storage ownership state: $path" >&2; return 2; }
    done
  else
    # An interrupted transaction may precede identity/key, environment, or
    # configuration-ledger publication. Any state that is present must still be
    # a regular non-symlink file, identity/key publication must be paired, and
    # the caller proves present paths are owned by the transaction marker.
    for path in "$identity" "$local_key" "$key" "$env" "$ledger"; do
      if [[ -e "$path" || -L "$path" ]]; then
        [[ -f "$path" && ! -L "$path" ]] || {
          echo "incomplete storage ownership state: $path" >&2
          return 2
        }
      fi
    done
    { [[ -f "$identity" && -f "$local_key" ]] ||
      [[ ! -e "$identity" && ! -e "$local_key" ]]; } || {
      echo "incomplete storage ownership state: identity/local-key publication is partial" >&2
      return 2
    }
    if [[ -e "$identity" || -L "$identity" || -e "$key" || -L "$key" ]]; then
      [[ -f "$identity" && ! -L "$identity" && -f "$key" && ! -L "$key" ]] || {
        echo "incomplete storage ownership state: identity/key publication is partial" >&2
        return 2
      }
    fi
    if [[ -e "$env" || -L "$env" ]]; then
      [[ -f "$key" && ! -L "$key" && -f "$identity" && ! -L "$identity" ]] || {
        echo "incomplete storage ownership state: $env" >&2
        return 2
      }
    fi
    if [[ ! -e "$ledger" && ! -L "$ledger" ]]; then
      require_ledger=0
    fi
  fi
  local identity_output identity_values=() installation_id site_id artifact
  if [[ -e "$identity" || -L "$identity" || -e "$key" || -L "$key" ]]; then
    [[ -f "$identity" && ! -L "$identity" && -f "$key" && ! -L "$key" ]] || return 2
    identity_output="$(o3k_storage_identity_values "$identity")" || {
      echo "installation identity is malformed or unverified" >&2; return 2;
    }
    mapfile -t identity_values <<<"$identity_output"
    [[ "${#identity_values[@]}" == 3 ]] || return 2
    installation_id="${identity_values[0]}"
    site_id="${identity_values[1]}"
    artifact="${identity_values[2]}"
    o3k_storage_py scope-digest "$identity" "$key" "$namespace" storage >/dev/null || return 2
  fi
  local transaction_arg=""
  if [[ "$mode" == existing ]]; then
    [[ -f "$projection" && ! -L "$projection" ]] || {
      echo "completed storage scope projection is missing or unsafe: $projection" >&2
      return 2
    }
    [[ -f "$transaction" && ! -L "$transaction" ]] || {
      echo "completed storage transaction is missing or unsafe: $transaction" >&2
      return 2
    }
    transaction_arg="$transaction"
  elif [[ -e "$projection" || -L "$projection" ]]; then
    [[ -f "$projection" && ! -L "$projection" ]] || return 2
    [[ -f "$transaction" && ! -L "$transaction" ]] || return 2
    transaction_arg="$transaction"
  fi
  python3 - "$identity" "$ledger" "$root" "$vg" "$pool" "$namespace" "$mode" "$require_ledger" <<'PY' || return 2
import hashlib, json, pathlib, re, sys
identity = pathlib.Path(sys.argv[1])
ledger = pathlib.Path(sys.argv[2])
root = pathlib.Path(sys.argv[3])
vg, pool, namespace, mode = sys.argv[4:8]
require_ledger = sys.argv[8] == '1'
def unique_object(pairs):
    result = {}
    for key, item in pairs:
        if key in result:
            raise ValueError('duplicate installation identity key')
        result[key] = item
    return result
if identity.exists():
    try:
        value = json.loads(identity.read_text(), object_pairs_hook=unique_object)
    except (OSError, ValueError) as error:
        raise SystemExit(f'malformed installation identity: {error}')
    payload = value.get('payload') if isinstance(value, dict) else None
    if not isinstance(payload, dict) or not isinstance(payload.get('installation_id'), str) or not payload['installation_id']:
        raise SystemExit('installation identity lacks installation_id')
env_path = root / 'storage/o3k-storage.env'
if env_path.exists():
    env_lines = env_path.read_text().splitlines()
    env_values = {}
    for line in env_lines:
        if not re.fullmatch(r'[A-Z][A-Z0-9_]*=[^\r\n\0]*', line):
            raise SystemExit('malformed storage environment line')
        key, value = line.split('=', 1)
        if key in env_values:
            raise SystemExit(f'duplicate storage environment binding: {key}')
        env_values[key] = value
    expected = {
        'O3K_STORAGE_VOLUME_GROUP': vg,
        'O3K_STORAGE_THIN_POOL': pool,
        'O3K_STORAGE_NAMESPACE': namespace,
        'O3K_STORAGE_OWNERSHIP_KEY_FILE': str(root / 'storage/ownership.key'),
        'O3K_STORAGE_INSTALLATION_ID_FILE': str(identity),
    }
    for key, expected_value in expected.items():
        if env_values.get(key) != expected_value:
            raise SystemExit(f'storage binding mismatch: {key}')
if require_ledger:
    rows = {}
    for line in ledger.read_text().splitlines():
        parts = line.split('\t')
        if (len(parts) != 3 or parts[0] not in ('o3k-config-file-v1', 'o3k-config-file-v2')
                or not re.fullmatch(r'[A-Za-z0-9._/-]+', parts[1])
                or parts[1].startswith('/') or parts[1].endswith('/')
                or any(component in ('', '.', '..') for component in parts[1].split('/'))
                or not re.fullmatch(r'[0-9a-f]{64}', parts[2])):
            raise SystemExit('malformed configuration ownership ledger')
        if parts[0] == 'o3k-config-file-v2' and parts[1] not in (
                'storage/o3k-storage.env', 'o3kd.env', 'o3k-compute.env'):
            raise SystemExit('v2 ledger entry is not an epoch configuration')
        if parts[1] in rows:
            raise SystemExit(f'duplicate ledger entry: {parts[1]}')
        rows[parts[1]] = (parts[0], parts[2])
    projection_rel = 'storage/o3k-storage-scope-v1.json'
    required = ['installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env']
    if mode == 'existing' or (root / projection_rel).exists():
        required.append(projection_rel)
    if mode == 'interrupted':
        required = [rel for rel in required if (root / rel).exists()]
    for rel in required:
        record = rows.get(rel)
        if record is None:
            raise SystemExit(f'ledger mismatch: {rel}')
        marker, expected_digest = record
        content = (root / rel).read_bytes()
        if marker == 'o3k-config-file-v2' and rel == 'storage/o3k-storage.env':
            key = b'O3K_STORAGE_AGENT_EPOCH='
            lines = []
            matches = 0
            for line in content.splitlines(keepends=True):
                if line.rstrip(b'\r\n').startswith(key):
                    value = line.rstrip(b'\r\n')[len(key):].decode('ascii', 'strict')
                    if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
                        raise SystemExit(f'malformed storage epoch: {rel}')
                    matches += 1
                    line = key + b'<epoch>\n'
                lines.append(line)
            if matches != 1:
                raise SystemExit(f'malformed storage epoch configuration: {rel}')
            content = b''.join(lines)
        if hashlib.sha256(content).hexdigest() != expected_digest:
            raise SystemExit(f'ledger mismatch: {rel}')
    for rel in rows:
        if rel in required:
            continue
        if rel in ('installation-identity.json', 'storage/ownership.key', 'storage/o3k-storage.env', projection_rel):
            if (root / rel).exists():
                continue
            raise SystemExit(f'ledger mismatch: {rel}')
PY
  if [[ -n "$transaction_arg" || -e "$projection" || -L "$projection" ]]; then
    o3k_storage_scope_projection_validate "$projection" \
      "$root/installation-identity.json" "$root/storage/ownership.key" \
      "$namespace" "$vg" "$pool" "${transaction_arg:-}" || return 2
  fi
}

# Caller-supplied interruption seam (install.sh maps this to its deterministic
# fault injection; isolated tests may define it to model process termination).
o3k_storage_fault() {
  if declare -F storage_fault_phase >/dev/null 2>&1; then
    storage_fault_phase "$1"
  fi
}

o3k_storage_transaction_tags() {
  local transaction_id="$1" installation_id="$2"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && -n "$installation_id" ]] || return 2
  local installation_digest
  installation_digest="$(printf '%s' "$installation_id" | sha256sum | awk '{print $1}')" || return 2
  printf 'o3k_tx_%s\no3k_inst_%s\n' "$transaction_id" "$installation_digest"
}

o3k_storage_scope_markers() {
  local config_dir="$1" namespace="${2:-o3k}"
  local identity="$config_dir/installation-identity.json"
  local key="$config_dir/storage/ownership.key"
  [[ -f "$identity" && ! -L "$identity" && -f "$key" && ! -L "$key" ]] || return 2
  local storage_hex pool_hex
  storage_hex="$(o3k_storage_scope_digest "$identity" "$key" "$namespace" storage)" || return 2
  pool_hex="$(o3k_storage_scope_digest "$identity" "$key" "$namespace" pool)" || return 2
  [[ "$storage_hex" =~ ^[0-9a-f]{64}$ && "$pool_hex" =~ ^[0-9a-f]{64}$ ]] || return 2
  printf 'o3k_storage_%s\no3k_pool_%s\n' "$storage_hex" "$pool_hex"
}

o3k_lvm_json_single_row() {
  local rows
  rows="$(o3k_lvm_json_rows "$@")" || return 2
  [[ -n "$rows" && "$rows" != *$'\n'* ]] || return 2
  printf '%s' "$rows"
}

o3k_storage_transaction_execute() {
  local config_dir="$1" requested_device="$2" vg="$3" pool="$4" artifact="$5" mode="$6"
  local tx_dir="$config_dir/storage/.transaction"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local lock="$tx_dir/o3k-storage-transaction.lock"
  [[ "$mode" == fresh || "$mode" == interrupted || "$mode" == existing ]] || return 2
  [[ "$artifact" =~ ^[0-9a-f]{64}$ ]] || return 2
  local dir_create=0
  [[ "$mode" == fresh ]] && dir_create=1
  o3k_storage_transaction_dir_prepare "$config_dir/storage" "$dir_create" || return 2
  local lock_mode=existing
  [[ "$mode" == fresh ]] && lock_mode=fresh
  local lock_rc=0
  o3k_storage_transaction_lock_acquire "$lock" "$lock_mode" || lock_rc=$?
  if [[ "$lock_rc" == 3 ]]; then
    return 3
  elif [[ "$lock_rc" != 0 ]]; then
    return 2
  fi
  local identity_output identity_values=() installation_id site_id identity_artifact
  identity_output="$(o3k_storage_identity_values "$config_dir/installation-identity.json")" || { o3k_storage_transaction_release; return 2; }
  mapfile -t identity_values <<<"$identity_output"
  [[ "${#identity_values[@]}" == 3 ]] || { o3k_storage_transaction_release; return 2; }
  installation_id="${identity_values[0]}"
  site_id="${identity_values[1]}"
  identity_artifact="${identity_values[2]}"
  [[ "$identity_artifact" == "$artifact" ]] || { o3k_storage_transaction_release; return 2; }
  local raw_device
  raw_device="$(readlink -f -- "$requested_device" 2>/dev/null)" || { o3k_storage_transaction_release; return 2; }
  [[ "$raw_device" =~ ^/dev/[A-Za-z0-9._+:-]+$ && "$raw_device" != */../* && "$raw_device" != */.. ]] || { o3k_storage_transaction_release; return 2; }
  o3k_storage_is_block_device "$raw_device" || { o3k_storage_transaction_release; return 2; }
  local raw_device_dev_t raw_device_sysfs raw_device_identity
  raw_device_dev_t="$(o3k_storage_device_dev_t "$raw_device")" || { o3k_storage_transaction_release; return 2; }
  raw_device_sysfs="$(o3k_storage_device_sysfs_path "$raw_device_dev_t")" || { o3k_storage_transaction_release; return 2; }
  raw_device_identity="$(o3k_storage_device_identity_value "$raw_device")" || { o3k_storage_transaction_release; return 2; }
  local transaction_id=""
  if [[ "$mode" == fresh ]]; then
    o3k_check_raw_storage_device "$raw_device" || { o3k_storage_transaction_release; return 2; }
    o3k_verify_storage_device_binding "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" "$raw_device_identity" || { o3k_storage_transaction_release; return 2; }
    [[ ! -e "$storage_transaction" && ! -L "$storage_transaction" ]] || { o3k_storage_transaction_release; return 2; }
    transaction_id="$(openssl rand -hex 32 2>/dev/null)" || { o3k_storage_transaction_release; return 2; }
    o3k_write_storage_transaction "$storage_transaction" "$artifact" "$installation_id" \
      "$transaction_id" "$raw_device" "$raw_device_identity" "$vg" "$pool" \
      "$site_id" "$raw_device_dev_t" "$raw_device_sysfs" || { o3k_storage_transaction_release; return 2; }
  else
    o3k_validate_storage_transaction "$storage_transaction" "$artifact" "$installation_id" \
      "$site_id" "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" \
      "$raw_device_identity" "$vg" "$pool" || { o3k_storage_transaction_release; return 2; }
    o3k_verify_storage_device_binding "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" "$raw_device_identity" || { o3k_storage_transaction_release; return 2; }
    transaction_id="$(o3k_storage_transaction_field "$storage_transaction" transaction_id)"
    [[ "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || { o3k_storage_transaction_release; return 2; }
  fi
  local storage_phase
  storage_phase="$(o3k_storage_transaction_field "$storage_transaction" phase)"
  o3k_storage_attempts_validate "$tx_dir" "$transaction_id" "$storage_phase" || { o3k_storage_transaction_release; return 2; }
  o3k_storage_fault disk-selected
  if [[ "$storage_phase" == disk-selected ]]; then
    o3k_check_raw_storage_device "$raw_device" || { o3k_storage_transaction_release; return 2; }
  fi
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || { o3k_storage_transaction_release; return 2; }
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  [[ "$storage_tx_tag" == o3k_tx_* && "$storage_inst_tag" == o3k_inst_* ]] || { o3k_storage_transaction_release; return 2; }
  export O3K_STORAGE_TX_TAG="$storage_tx_tag" O3K_STORAGE_INST_TAG="$storage_inst_tag" \
    O3K_STORAGE_TRANSACTION_ID="$transaction_id" O3K_STORAGE_TX_DIR="$tx_dir" \
    O3K_STORAGE_TRANSACTION="$storage_transaction"
  if [[ "$storage_phase" == disk-selected ]]; then
    o3k_check_raw_storage_device "$raw_device" || { o3k_storage_transaction_release; return 2; }
    o3k_verify_storage_device_binding "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" "$raw_device_identity" || { o3k_storage_transaction_release; return 2; }
    local attempt_id
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" pvcreate "$raw_device" pv-created)" || { o3k_storage_transaction_release; return 2; }
    o3k_storage_fault tag-before-mutation
    pvcreate --yes "$raw_device" >/dev/null || { o3k_storage_transaction_release; return 2; }
    local pv_rows pv_uuid
    pv_rows="$(o3k_lvm_json_single_row pv pv_uuid --devices "$raw_device")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r pv_uuid <<<"$pv_rows"
    o3k_valid_lvm_uuid "$pv_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" pv-created pv_uuid "$pv_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_update_storage_transaction "$storage_transaction" pv-created "$attempt_id" pv_uuid "$pv_uuid" || { o3k_storage_transaction_release; return 2; }
    storage_phase=pv-created
    o3k_storage_fault pv-created
  fi
  if [[ "$storage_phase" == pv-created ]]; then
    local pv_uuid pv_row pv_name pv_vg pv_observed_uuid attempt_id
    pv_uuid="$(o3k_storage_transaction_field "$storage_transaction" pv_uuid)"
    pv_row="$(o3k_lvm_json_single_row pv pv_name,vg_name,pv_uuid --devices "$raw_device")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r pv_name pv_vg pv_observed_uuid <<<"$pv_row"
    [[ "$pv_observed_uuid" != *$'\x1f'* && "$pv_name" == "$raw_device" && -z "$pv_vg" && "$pv_observed_uuid" == "$pv_uuid" ]] || { o3k_storage_transaction_release; return 2; }
    o3k_valid_lvm_uuid "$pv_uuid" || { o3k_storage_transaction_release; return 2; }
    local existing_vg_rows existing_vg_uuid
    existing_vg_rows="$(o3k_lvm_json_rows vg vg_uuid --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    [[ -z "$existing_vg_rows" || "$existing_vg_rows" != *$'\n'* ]] || { o3k_storage_transaction_release; return 2; }
    existing_vg_uuid="$existing_vg_rows"
    [[ -z "$existing_vg_uuid" ]] || { o3k_storage_transaction_release; return 2; }
    o3k_verify_storage_device_binding "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" "$raw_device_identity" || { o3k_storage_transaction_release; return 2; }
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" vgcreate "$vg" vg-created)" || { o3k_storage_transaction_release; return 2; }
    vgcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag" "$vg" "$raw_device" >/dev/null || { o3k_storage_transaction_release; return 2; }
    local vg_row vg_uuid vg_pv_count
    vg_row="$(o3k_lvm_json_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r vg_uuid vg_pv_count <<<"$vg_row"
    [[ "$vg_pv_count" != *$'\x1f'* && "$vg_pv_count" == 1 ]] || { o3k_storage_transaction_release; return 2; }
    o3k_valid_lvm_uuid "$vg_uuid" || { o3k_storage_transaction_release; return 2; }
    local vg_member_row vg_member
    vg_member_row="$(o3k_lvm_json_single_row pv pv_name --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r vg_member <<<"$vg_member_row"
    [[ "$vg_member" == "$raw_device" ]] || { o3k_storage_transaction_release; return 2; }
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" vg-created vg_uuid "$vg_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_update_storage_transaction "$storage_transaction" vg-created "$attempt_id" vg_uuid "$vg_uuid" || { o3k_storage_transaction_release; return 2; }
    storage_phase=vg-created
    o3k_storage_fault vg-created
  fi
  if [[ "$storage_phase" == vg-created ]]; then
    local vg_uuid vg_row observed_vg_uuid vg_pv_count attempt_id
    vg_uuid="$(o3k_storage_transaction_field "$storage_transaction" vg_uuid)"
    vg_row="$(o3k_lvm_json_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r observed_vg_uuid vg_pv_count <<<"$vg_row"
    [[ "$vg_pv_count" != *$'\x1f'* && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || { o3k_storage_transaction_release; return 2; }
    o3k_valid_lvm_uuid "$vg_uuid" || { o3k_storage_transaction_release; return 2; }
    local vg_member_row vg_member
    vg_member_row="$(o3k_lvm_json_single_row pv pv_name --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r vg_member <<<"$vg_member_row"
    [[ "$vg_member" == "$raw_device" ]] || { o3k_storage_transaction_release; return 2; }
    local observed_vg_tags scope_markers="" vg_scope_tag="" pool_scope_tag=""
    if scope_markers="$(o3k_storage_scope_markers "$config_dir" "${O3K_STORAGE_NAMESPACE:-o3k}")"; then
      vg_scope_tag="${scope_markers%%$'\n'*}"
      pool_scope_tag="${scope_markers##*$'\n'}"
    fi
    observed_vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    o3k_storage_tags_exact "$observed_vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$vg_scope_tag" 0 || { o3k_storage_transaction_release; return 2; }
    local existing_pool_rows existing_pool_uuid
    existing_pool_rows="$(o3k_lvm_json_rows lv lv_uuid --select "vg_name=${vg} && lv_name=${pool}")" || { o3k_storage_transaction_release; return 2; }
    [[ -z "$existing_pool_rows" || "$existing_pool_rows" != *$'\n'* ]] || { o3k_storage_transaction_release; return 2; }
    existing_pool_uuid="$existing_pool_rows"
    if [[ -n "$existing_pool_uuid" ]]; then
      o3k_storage_transaction_release
      return 2
    fi
    o3k_verify_storage_device_binding "$raw_device" "$raw_device_dev_t" "$raw_device_sysfs" "$raw_device_identity" || { o3k_storage_transaction_release; return 2; }
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" lvcreate "$vg/$pool" pool-created)" || { o3k_storage_transaction_release; return 2; }
    lvcreate --addtag "$storage_tx_tag" --addtag "$storage_inst_tag" --type thin-pool --zero y --yes -l 90%FREE -n "$pool" "$vg" >/dev/null || { o3k_storage_transaction_release; return 2; }
    local pool_row observed_pool_name observed_pool_vg pool_uuid pool_attr
    pool_row="$(o3k_lvm_json_single_row lv lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg}")" || { o3k_storage_transaction_release; return 2; }
    IFS=$'\x1f' read -r observed_pool_name observed_pool_vg pool_uuid pool_attr <<<"$pool_row"
    [[ "$pool_attr" != *$'\x1f'* && "$observed_pool_name" == "$pool" && "$observed_pool_vg" == "$vg" && "${pool_attr:0:1}" == t ]] || { o3k_storage_transaction_release; return 2; }
    o3k_valid_lvm_uuid "$pool_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" pool-created pool_uuid "$pool_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_update_storage_transaction "$storage_transaction" pool-created "$attempt_id" pool_uuid "$pool_uuid" || { o3k_storage_transaction_release; return 2; }
    o3k_storage_fault pool-created
  fi
  o3k_storage_transaction_verify "$tx_dir" "$raw_device" "$vg" "$pool" 0 || { o3k_storage_transaction_release; return 2; }
  return 0
}

o3k_lvm_json_optional_single_row() {
  local rows
  rows="$(o3k_lvm_json_rows "$@")" || return 2
  [[ -z "$rows" || "$rows" != *$'\n'* ]] || return 2
  printf '%s' "$rows"
}

_o3k_teardown_status() {
  local output
  output="$(o3k_storage_py teardown-status "$@")" || return 2
  [[ "$output" == none || "$output" =~ ^(pending|completed)\ [0-9a-f]{16}\ [1-9][0-9]*$ ]] || return 2
  printf '%s' "$output"
}

_o3k_teardown_parse_status() {
  local output="$1"
  local kind="" attempt_id="" seq=""
  read -r kind attempt_id seq <<<"$output"
  printf '%s\n%s\n%s\n' "$kind" "$attempt_id" "$seq"
}

_o3k_teardown_read_tx() { # tx_file -> canonical field lines
  o3k_storage_py tx-fields "$1"
}

_o3k_teardown_out_present() {
  local rows
  rows="$(o3k_lvm_json_rows vg vg_uuid --select "vg_name=${1}")" || return 2
  [[ -z "$rows" ]]
}

_o3k_teardown_lvs_absent() {
  local rows
  rows="$(o3k_lvm_json_rows lv lv_name --select "vg_name=${1}")" || return 2
  [[ -z "$rows" ]]
}

# Classify the exact activation state of the expected teardown LV set for a
# VG. The expected set is either the sole declared thin pool or (for a vg-only
# partial rollback shape) zero LVs. Require exact row/field grammar, reject
# missing/extra/duplicate/foreign rows and any activation value other than the
# real LVM active/inactive literals, and accept zero rows only when zero LVs
# are expected.
_o3k_teardown_activation_state() { # vg expected_lv(empty for zero-LV VG)
  local vg="$1" expected_lv="${2:-}" rows
  rows="$(o3k_lvm_activation_rows "$vg")" || return 2
  if [[ -z "$expected_lv" ]]; then
    [[ -z "$rows" ]] || return 2
    printf 'inactive'
    return 0
  fi
  if [[ "$rows" == "${expected_lv}"$'\x1f' ]]; then
    printf 'inactive'
    return 0
  fi
  if [[ "$rows" == "${expected_lv}"$'\x1factive' ]]; then
    printf 'active'
    return 0
  fi
  return 2
}

_o3k_teardown_activation_inactive() { # vg expected_lv
  local state
  state="$(_o3k_teardown_activation_state "$1" "${2:-}")" || return 2
  [[ "$state" == inactive ]]
}

_o3k_teardown_pv_row_matches() { # device expected_uuid expected_vg(empty for unassigned)
  local device="$1" expected_uuid="$2" expected_vg="$3" row name vg uuid
  row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "${device}")" || return 2
  [[ -n "$row" && "$row" != *$'\n'* ]] || return 2
  IFS=$'\x1f' read -r name vg uuid <<<"$row"
  [[ "$name" == "$device" && "$vg" == "$expected_vg" && "$uuid" == "$expected_uuid" ]]
}

# Verified, resumable teardown of one durable `owned` transaction. Every
# external removal is preceded by an exclusive durable intent and followed by
# a read-only post-state observation record; retries complete an interrupted
# observation from a prior intent or continue only from a durably observed
# post-state. Tags, UUIDs, device binding, scope projection, and transaction
# grammar are re-proved inside the held lock before each mutation.
o3k_storage_transaction_teardown_owned() {
  local config_dir="$1" device="$2" vg="$3" pool="$4"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local lock="$tx_dir/o3k-storage-transaction.lock"
  o3k_storage_transaction_dir_prepare "$storage_dir" 0 || return 2
  local lock_acquired=0 lock_rc=0
  if [[ -z "${O3K_STORAGE_LOCK_IN:-}" || -z "${O3K_STORAGE_LOCK_PID:-}" ]]; then
    o3k_storage_transaction_lock_acquire "$lock" existing || lock_rc=$?
    if [[ "$lock_rc" == 3 ]]; then return 3; elif [[ "$lock_rc" != 0 ]]; then return 2; fi
    lock_acquired=1
  fi
  local body_rc=0
  _o3k_teardown_owned_body "$config_dir" "$device" "$vg" "$pool" || body_rc=$?
  if [[ "$lock_acquired" == 1 ]]; then
    o3k_storage_transaction_release
  fi
  return "$body_rc"
}

_o3k_teardown_owned_body() {
  local config_dir="$1" device="$2" vg="$3" pool="$4"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local tx_file="$tx_dir/o3k-storage-transaction"
  local identity="$config_dir/installation-identity.json"
  local ownership_key="$storage_dir/ownership.key"
  local scope_path="$storage_dir/o3k-storage-scope-v1.json"
  local namespace="${O3K_STORAGE_NAMESPACE:-o3k}"
  local tx_out field
  local transaction_id="" installation_id="" site_id="" artifact="" tx_device=""
  local device_dev_t="" device_sysfs_path="" device_identity=""
  local tx_vg="" tx_pool="" phase="" pv_uuid="" vg_uuid="" pool_uuid=""
  tx_out="$(_o3k_teardown_read_tx "$tx_file")" || return 2
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      site_id) site_id="${field#*=}" ;;
      artifact_sha256) artifact="${field#*=}" ;;
      device) tx_device="${field#*=}" ;;
      device_dev_t) device_dev_t="${field#*=}" ;;
      device_sysfs_path) device_sysfs_path="${field#*=}" ;;
      device_identity) device_identity="${field#*=}" ;;
      vg) tx_vg="${field#*=}" ;;
      pool) tx_pool="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
      pv_uuid) pv_uuid="${field#*=}" ;;
      vg_uuid) vg_uuid="${field#*=}" ;;
      pool_uuid) pool_uuid="${field#*=}" ;;
      attempt_id|attempt_seq) ;;
      *) return 2 ;;
    esac
  done <<<"$tx_out"
  [[ "$phase" == owned && "$tx_device" == "$device" && "$tx_vg" == "$vg" \
    && "$tx_pool" == "$pool" && "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  local identity_out identity_values=()
  identity_out="$(o3k_storage_identity_values "$identity")" || return 2
  mapfile -t identity_values <<<"$identity_out"
  [[ "${#identity_values[@]}" == 3 && "${identity_values[0]}" == "$installation_id" \
    && "${identity_values[1]}" == "$site_id" && "${identity_values[2]}" == "$artifact" ]] || return 2
  o3k_storage_scope_projection_validate "$scope_path" "$identity" "$ownership_key" \
    "$namespace" "$vg" "$pool" "$tx_file" || return 2

  local vg_row pv_row pv_name pv_vg pv_observed_uuid
  local status_output status_kind status_id status_seq
  local deactivate_kind="" deactivate_id="" vgremove_kind="" vgremove_id=""
  local pvremove_kind="" pvremove_id=""
  vg_row="$(o3k_lvm_json_optional_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
  if [[ -n "$vg_row" ]]; then
    o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
    # An already-observed removal is authoritative: a reappearing object is
    # inconsistent and must fail closed.
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned pv-remove "$device")" || return 2
    read -r status_kind _ _ <<<"$status_output"
    [[ "$status_kind" != completed ]] || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-remove "$vg")" || return 2
    read -r vgremove_kind vgremove_id _ <<<"$status_output"
    [[ "$vgremove_kind" != completed ]] || return 2

    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-deactivate "$vg")" || return 2
    read -r deactivate_kind deactivate_id _ <<<"$status_output"
    if [[ "$deactivate_kind" != completed ]]; then
      local attempt_id="" activation_state="" deactivate_needed=0
      if [[ "$deactivate_kind" == pending ]]; then
        attempt_id="$deactivate_id"
        o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
        activation_state="$(_o3k_teardown_activation_state "$vg" "$pool")" || return 2
        [[ "$activation_state" == active ]] && deactivate_needed=1
      else
        o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
        # Reject malformed/foreign activation state before any new mutation or record.
        activation_state="$(_o3k_teardown_activation_state "$vg" "$pool")" || return 2
        [[ "$activation_state" == active || "$activation_state" == inactive ]] || return 2
        o3k_storage_fault teardown-vg-deactivate-before-intent || return 2
        attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
          vg-deactivate "$vg" owned owned)" || return 2
        o3k_storage_fault teardown-vg-deactivate-after-intent || return 2
        o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
        deactivate_needed=1
      fi
      if (( deactivate_needed )); then
        vgchange --yes -an "$vg" >/dev/null || return 2
        o3k_storage_fault teardown-vg-deactivate-after-mutation || return 2
        o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
      fi
      _o3k_teardown_activation_inactive "$vg" "$pool" || return 2
      o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
      o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
        owned observed "vg-deactivated" || return 2
      o3k_update_storage_transaction "$tx_file" owned "$attempt_id" || return 2
      o3k_storage_fault teardown-vg-deactivate-after-record || return 2
    fi

    local attempt_id=""
    o3k_storage_fault teardown-vg-remove-before-intent || return 2
    o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
    if [[ "$vgremove_kind" == pending ]]; then
      attempt_id="$vgremove_id"
    else
      attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
        vg-remove "$vg" owned owned)" || return 2
      o3k_storage_fault teardown-vg-remove-after-intent || return 2
      o3k_storage_transaction_verify "$tx_dir" "$device" "$vg" "$pool" 1 || return 2
    fi
    vgremove --yes "$vg" >/dev/null || return 2
    o3k_storage_fault teardown-vg-remove-after-mutation || return 2
    local after_vg="" after_lv="" after_pv=""
    after_vg="$(o3k_lvm_json_optional_single_row vg vg_uuid --select "vg_name=${vg}")" || return 2
    [[ -z "$after_vg" ]] || return 2
    after_lv="$(o3k_lvm_json_rows lv lv_name --select "vg_name=${vg}")" || return 2
    [[ -z "$after_lv" ]] || return 2
    _o3k_teardown_pv_row_matches "$device" "$pv_uuid" "" || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      owned observed "vg-removed" || return 2
    o3k_update_storage_transaction "$tx_file" owned "$attempt_id" || return 2
    o3k_storage_fault teardown-vg-remove-after-record || return 2
  else
    # VG absent: require durable evidence that cleanup reached this state.
    _o3k_teardown_lvs_absent "$vg" || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-remove "$vg")" || return 2
    read -r vgremove_kind status_id status_seq <<<"$status_output"
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-deactivate "$vg")" || return 2
    read -r deactivate_kind _ _ <<<"$status_output"
    [[ "$deactivate_kind" == completed ]] || return 2
    case "$vgremove_kind" in
      completed)
        ;;
      pending)
        _o3k_teardown_pv_row_matches "$device" "$pv_uuid" "" || return 2
        o3k_storage_attempt_record "$tx_dir" "$status_id" "$transaction_id" \
          owned observed "vg-removed" || return 2
        o3k_update_storage_transaction "$tx_file" owned "$status_id" || return 2
        ;;
      *)
        return 2
        ;;
    esac
  fi

  status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned pv-remove "$device")" || return 2
  read -r pvremove_kind status_id status_seq <<<"$status_output"
  pvremove_id="$status_id"
  pv_row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "$device")" || return 2
  if [[ -n "$pv_row" ]]; then
    IFS=$'\x1f' read -r pv_name pv_vg pv_observed_uuid <<<"$pv_row"
    [[ "$pv_row" != *$'\n'* && "$pv_name" == "$device" && -z "$pv_vg" \
      && "$pv_observed_uuid" == "$pv_uuid" ]] || return 2
    [[ "$pvremove_kind" != completed ]] || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-remove "$vg")" || return 2
    read -r vgremove_kind _ _ <<<"$status_output"
    [[ "$vgremove_kind" == completed ]] || return 2
    _o3k_teardown_out_present "$vg" || return 2
    _o3k_teardown_lvs_absent "$vg" || return 2
    local attempt_id=""
    o3k_storage_fault teardown-pv-remove-before-intent || return 2
    o3k_verify_storage_device_binding "$device" "$device_dev_t" \
      "$device_sysfs_path" "$device_identity" || return 2
    if [[ "$pvremove_kind" == pending ]]; then
      attempt_id="$pvremove_id"
    else
      attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
        pv-remove "$device" owned owned)" || return 2
      o3k_storage_fault teardown-pv-remove-after-intent || return 2
      o3k_verify_storage_device_binding "$device" "$device_dev_t" \
        "$device_sysfs_path" "$device_identity" || return 2
    fi
    _o3k_teardown_out_present "$vg" || return 2
    _o3k_teardown_lvs_absent "$vg" || return 2
    _o3k_teardown_pv_row_matches "$device" "$pv_uuid" "" || return 2
    pvremove --yes "$device" >/dev/null || return 2
    o3k_storage_fault teardown-pv-remove-after-mutation || return 2
    local after_pv=""
    after_pv="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "$device")" || return 2
    [[ -z "$after_pv" ]] || return 2
    _o3k_teardown_out_present "$vg" || return 2
    _o3k_teardown_lvs_absent "$vg" || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      owned observed "pv-removed" || return 2
    o3k_update_storage_transaction "$tx_file" owned "$attempt_id" || return 2
    o3k_storage_fault teardown-pv-remove-after-record || return 2
  else
    case "$pvremove_kind" in
      completed)
        ;;
      pending)
        status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" owned vg-remove "$vg")" || return 2
        read -r vgremove_kind _ _ <<<"$status_output"
        [[ "$vgremove_kind" == completed ]] || return 2
        _o3k_teardown_out_present "$vg" || return 2
        _o3k_teardown_lvs_absent "$vg" || return 2
        o3k_storage_attempt_record "$tx_dir" "$status_id" "$transaction_id" \
          owned observed "pv-removed" || return 2
        o3k_update_storage_transaction "$tx_file" owned "$status_id" || return 2
        ;;
      *)
        return 2
        ;;
    esac
  fi
  return 0
}

_o3k_teardown_intent_present() { # tx_dir transaction_id phase operation target
  local output
  output="$(o3k_storage_py intent-status "$@")" || return 2
  [[ "$output" == present || "$output" == none ]] || return 2
  [[ "$output" == present ]]
}

# Validate one exact rollback-provisioned live shape before/after an external
# mutation. The durable transaction and identity are re-read every time.
_o3k_teardown_partial_check() { # config_dir device vg pool namespace expected(shape)
  local config_dir="$1" device="$2" vg="$3" pool="$4" namespace="$5" expected="$6"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local tx_file="$tx_dir/o3k-storage-transaction"
  local identity="$config_dir/installation-identity.json"
  local ownership_key="$storage_dir/ownership.key"
  local tx_out field
  local transaction_id="" installation_id="" site_id="" artifact="" tx_device=""
  local device_dev_t="" device_sysfs_path="" device_identity=""
  local tx_vg="" tx_pool="" phase="" pv_uuid="" vg_uuid="" pool_uuid=""
  tx_out="$(_o3k_teardown_read_tx "$tx_file")" || return 2
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      site_id) site_id="${field#*=}" ;;
      artifact_sha256) artifact="${field#*=}" ;;
      device) tx_device="${field#*=}" ;;
      device_dev_t) device_dev_t="${field#*=}" ;;
      device_sysfs_path) device_sysfs_path="${field#*=}" ;;
      device_identity) device_identity="${field#*=}" ;;
      vg) tx_vg="${field#*=}" ;;
      pool) tx_pool="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
      pv_uuid) pv_uuid="${field#*=}" ;;
      vg_uuid) vg_uuid="${field#*=}" ;;
      pool_uuid) pool_uuid="${field#*=}" ;;
      attempt_id|attempt_seq) ;;
      *) return 2 ;;
    esac
  done <<<"$tx_out"
  [[ "$tx_device" == "$device" && "$tx_vg" == "$vg" && "$tx_pool" == "$pool" \
    && "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  local identity_out identity_values=()
  identity_out="$(o3k_storage_identity_values "$identity")" || return 2
  mapfile -t identity_values <<<"$identity_out"
  [[ "${#identity_values[@]}" == 3 && "${identity_values[0]}" == "$installation_id" \
    && "${identity_values[1]}" == "$site_id" && "${identity_values[2]}" == "$artifact" ]] || return 2
  o3k_verify_storage_device_binding "$device" "$device_dev_t" \
    "$device_sysfs_path" "$device_identity" || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local markers storage_scope_tag pool_scope_tag
  markers="$(o3k_storage_scope_markers "$config_dir" "$namespace")" || return 2
  storage_scope_tag="${markers%%$'\n'*}"
  pool_scope_tag="${markers##*$'\n'}"
  local require_scope=0
  [[ "$phase" == owned ]] && require_scope=1
  local vg_row="" lv_row="" pv_row="" lv_all=""
  vg_row="$(o3k_lvm_json_optional_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
  lv_row="$(o3k_lvm_json_optional_single_row lv lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  lv_all="$(o3k_lvm_json_rows lv lv_name --select "vg_name=${vg}")" || return 2
  pv_row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "${device}")" || return 2
  case "$expected" in
    vg-pool)
      [[ -n "$vg_row" && -n "$lv_row" && -n "$pv_row" && -n "$pv_uuid" \
        && -n "$vg_uuid" && -n "$pool_uuid" ]] || return 2
      local found_vg_uuid vg_pv_count found_lv_name found_lv_vg found_lv_uuid found_lv_attr
      local pv_name pv_vg found_pv_uuid
      IFS=$'\x1f' read -r found_vg_uuid vg_pv_count <<<"$vg_row"
      [[ "$found_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || return 2
      IFS=$'\x1f' read -r found_lv_name found_lv_vg found_lv_uuid found_lv_attr <<<"$lv_row"
      [[ "$found_lv_name" == "$pool" && "$found_lv_vg" == "$vg" \
        && "$found_lv_uuid" == "$pool_uuid" && "${found_lv_attr:0:1}" == t ]] || return 2
      IFS=$'\x1f' read -r pv_name pv_vg found_pv_uuid <<<"$pv_row"
      [[ "$pv_name" == "$device" && "$pv_vg" == "$vg" && "$found_pv_uuid" == "$pv_uuid" ]] || return 2
      [[ "$lv_all" == "$pool" ]] || return 2
      local vg_tags pool_tags
      vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
      pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
      o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" "$require_scope" || return 2
      o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" "$require_scope" || return 2
      ;;
    vg-only)
      [[ -n "$vg_row" && -z "$lv_row" && -z "$lv_all" && -n "$pv_row" \
        && -n "$pv_uuid" && -n "$vg_uuid" ]] || return 2
      local found_vg_uuid vg_pv_count pv_name pv_vg found_pv_uuid pv_member vg_tags
      IFS=$'\x1f' read -r found_vg_uuid vg_pv_count <<<"$vg_row"
      [[ "$found_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || return 2
      IFS=$'\x1f' read -r pv_name pv_vg found_pv_uuid <<<"$pv_row"
      [[ "$pv_name" == "$device" && "$pv_vg" == "$vg" && "$found_pv_uuid" == "$pv_uuid" ]] || return 2
      pv_member="$(o3k_lvm_json_single_row pv pv_name --select "vg_name=${vg}")" || return 2
      [[ "$pv_member" == "$device" ]] || return 2
      vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
      o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" "$require_scope" || return 2
      ;;
    pv-only)
      [[ -z "$vg_row" && -z "$lv_row" && -z "$lv_all" && -n "$pv_row" \
        && -n "$pv_uuid" ]] || return 2
      local pv_name pv_vg found_pv_uuid
      IFS=$'\x1f' read -r pv_name pv_vg found_pv_uuid <<<"$pv_row"
      [[ "$pv_name" == "$device" && -z "$pv_vg" && "$found_pv_uuid" == "$pv_uuid" ]] || return 2
      ;;
    absent)
      [[ -z "$vg_row" && -z "$lv_row" && -z "$lv_all" && -z "$pv_row" ]] || return 2
      ;;
    *)
      return 2
      ;;
  esac
}

# Rollback for a partially provisioned disposable profile transaction. Every
# removal uses the same durable intent/observation grammar and retry proof as
# owned teardown, while creation phases that were not yet persisted are first
# reconciled from exact live transaction-tagged objects and matching creation
# intents.
o3k_storage_transaction_teardown_partial() {
  local config_dir="$1" device="$2" vg="$3" pool="$4" namespace="${5:-o3k}"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local lock="$tx_dir/o3k-storage-transaction.lock"
  o3k_storage_transaction_dir_prepare "$storage_dir" 0 || return 2
  local lock_acquired=0 lock_rc=0
  if [[ -z "${O3K_STORAGE_LOCK_IN:-}" || -z "${O3K_STORAGE_LOCK_PID:-}" ]]; then
    o3k_storage_transaction_lock_acquire "$lock" existing || lock_rc=$?
    if [[ "$lock_rc" == 3 ]]; then return 3; elif [[ "$lock_rc" != 0 ]]; then return 2; fi
    lock_acquired=1
  fi
  local body_rc=0
  _o3k_teardown_partial_body "$config_dir" "$device" "$vg" "$pool" "$namespace" || body_rc=$?
  if [[ "$lock_acquired" == 1 ]]; then
    o3k_storage_transaction_release
  fi
  return "$body_rc"
}

_o3k_teardown_partial_phase_rank() {
  case "$1" in
    disk-selected) printf '0' ;;
    pv-created) printf '1' ;;
    vg-created) printf '2' ;;
    pool-created) printf '3' ;;
    owned) printf '4' ;;
    *) return 2 ;;
  esac
}

_o3k_teardown_partial_body() {
  local config_dir="$1" device="$2" vg="$3" pool="$4" namespace="$5"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local tx_file="$tx_dir/o3k-storage-transaction"
  local identity="$config_dir/installation-identity.json"
  local tx_out field
  local transaction_id="" installation_id="" site_id="" artifact="" tx_device=""
  local device_dev_t="" device_sysfs_path="" device_identity=""
  local tx_vg="" tx_pool="" phase="" pv_uuid="" vg_uuid="" pool_uuid=""
  tx_out="$(_o3k_teardown_read_tx "$tx_file")" || return 2
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      site_id) site_id="${field#*=}" ;;
      artifact_sha256) artifact="${field#*=}" ;;
      device) tx_device="${field#*=}" ;;
      device_dev_t) device_dev_t="${field#*=}" ;;
      device_sysfs_path) device_sysfs_path="${field#*=}" ;;
      device_identity) device_identity="${field#*=}" ;;
      vg) tx_vg="${field#*=}" ;;
      pool) tx_pool="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
      pv_uuid) pv_uuid="${field#*=}" ;;
      vg_uuid) vg_uuid="${field#*=}" ;;
      pool_uuid) pool_uuid="${field#*=}" ;;
      attempt_id|attempt_seq) ;;
      *) return 2 ;;
    esac
  done <<<"$tx_out"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && "$tx_device" == "$device" \
    && "$tx_vg" == "$vg" && "$tx_pool" == "$pool" ]] || return 2
  local phase_rank
  phase_rank="$(_o3k_teardown_partial_phase_rank "$phase")" || return 2
  local identity_out identity_values=()
  identity_out="$(o3k_storage_identity_values "$identity")" || return 2
  mapfile -t identity_values <<<"$identity_out"
  [[ "${#identity_values[@]}" == 3 && "${identity_values[0]}" == "$installation_id" \
    && "${identity_values[1]}" == "$site_id" && "${identity_values[2]}" == "$artifact" ]] || return 2
  o3k_verify_storage_device_binding "$device" "$device_dev_t" \
    "$device_sysfs_path" "$device_identity" || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local markers storage_scope_tag pool_scope_tag
  markers="$(o3k_storage_scope_markers "$config_dir" "$namespace")" || return 2
  storage_scope_tag="${markers%%$'\n'*}"
  pool_scope_tag="${markers##*$'\n'}"

  local vg_row pv_row lv_row lv_all
  vg_row="$(o3k_lvm_json_optional_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
  lv_row="$(o3k_lvm_json_optional_single_row lv lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  lv_all="$(o3k_lvm_json_rows lv lv_name --select "vg_name=${vg}")" || return 2
  pv_row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "$device")" || return 2
  local pv_name="" pv_vg="" pv_uuid_actual="" vg_uuid_actual="" vg_pv_count=""
  local lv_name="" lv_vg="" lv_uuid_actual="" lv_attr=""
  local lv_entries=0 lv_only_pool=1 lv_entry=""
  while IFS= read -r lv_entry; do
    [[ -n "$lv_entry" ]] || continue
    lv_entries=$((lv_entries + 1))
    [[ "$lv_entry" == "$pool" ]] || lv_only_pool=0
  done <<<"$lv_all"
  if [[ -n "$pv_row" ]]; then
    IFS=$'\x1f' read -r pv_name pv_vg pv_uuid_actual <<<"$pv_row"
    [[ "$pv_name" == "$device" && ( -z "$pv_vg" || "$pv_vg" == "$vg" ) ]] || return 2
    o3k_valid_lvm_uuid "$pv_uuid_actual" || return 2
  fi
  if [[ -n "$vg_row" ]]; then
    IFS=$'\x1f' read -r vg_uuid_actual vg_pv_count <<<"$vg_row"
    o3k_valid_lvm_uuid "$vg_uuid_actual" || return 2
    [[ "$vg_pv_count" == 1 && -n "$pv_row" && "$pv_vg" == "$vg" ]] || return 2
    [[ -z "$pv_uuid" || "$pv_uuid" == "$pv_uuid_actual" ]] || return 2
    [[ -z "$vg_uuid" || "$vg_uuid" == "$vg_uuid_actual" ]] || return 2
    local vg_tags
    vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
    o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 0 || return 2
  else
    [[ "$lv_entries" == 0 ]] || return 2
  fi
  if [[ -n "$lv_row" ]]; then
    IFS=$'\x1f' read -r lv_name lv_vg lv_uuid_actual lv_attr <<<"$lv_row"
    o3k_valid_lvm_uuid "$lv_uuid_actual" || return 2
    [[ -n "$vg_row" && "$lv_name" == "$pool" && "$lv_vg" == "$vg" \
      && "${lv_attr:0:1}" == t && "$lv_entries" == 1 && "$lv_only_pool" == 1 ]] || return 2
    [[ -z "$pool_uuid" || "$pool_uuid" == "$lv_uuid_actual" ]] || return 2
    local pool_tags
    pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
    o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 0 || return 2
  else
    [[ "$lv_entries" == 0 ]] || return 2
  fi

  # Reconcile creation phases from exact live tags/UUIDs and matching durable
  # creation intents before any removal.
  if [[ "$phase" == disk-selected && -n "$pv_row" ]]; then
    [[ -z "$vg_row" && -z "$lv_row" ]] || return 2
    _o3k_teardown_intent_present "$tx_dir" "$transaction_id" \
      pv-created pvcreate "$device" || return 2
    local attempt_id
    o3k_storage_fault teardown-reconcile-pv-before-intent || return 2
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
      teardown-reconcile-pv "$device" pv-created pv-created)" || return 2
    o3k_storage_fault teardown-reconcile-pv-after-intent || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      pv-created pv_uuid "$pv_uuid_actual" || return 2
    o3k_update_storage_transaction "$tx_file" pv-created "$attempt_id" \
      pv_uuid "$pv_uuid_actual" || return 2
    phase="pv-created"; pv_uuid="$pv_uuid_actual"
    o3k_storage_fault teardown-reconcile-pv-after-record || return 2
  fi
  if [[ "$phase" == pv-created && -n "$vg_row" ]]; then
    _o3k_teardown_intent_present "$tx_dir" "$transaction_id" \
      vg-created vgcreate "$vg" || return 2
    local attempt_id
    o3k_storage_fault teardown-reconcile-vg-before-intent || return 2
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
      teardown-reconcile-vg "$vg" vg-created vg-created)" || return 2
    o3k_storage_fault teardown-reconcile-vg-after-intent || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      vg-created vg_uuid "$vg_uuid_actual" || return 2
    o3k_update_storage_transaction "$tx_file" vg-created "$attempt_id" \
      vg_uuid "$vg_uuid_actual" || return 2
    phase="vg-created"; vg_uuid="$vg_uuid_actual"
    o3k_storage_fault teardown-reconcile-vg-after-record || return 2
  fi
  if [[ "$phase" == vg-created && -n "$lv_row" ]]; then
    _o3k_teardown_intent_present "$tx_dir" "$transaction_id" \
      pool-created lvcreate "$vg/$pool" || return 2
    local attempt_id
    o3k_storage_fault teardown-reconcile-pool-before-intent || return 2
    attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
      teardown-reconcile-pool "$vg/$pool" pool-created pool-created)" || return 2
    o3k_storage_fault teardown-reconcile-pool-after-intent || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      pool-created pool_uuid "$lv_uuid_actual" || return 2
    o3k_update_storage_transaction "$tx_file" pool-created "$attempt_id" \
      pool_uuid "$lv_uuid_actual" || return 2
    phase="pool-created"; pool_uuid="$lv_uuid_actual"
    o3k_storage_fault teardown-reconcile-pool-after-record || return 2
  fi
  phase_rank="$(_o3k_teardown_partial_phase_rank "$phase")" || return 2

  local status_output status_kind status_id status_seq
  local deactivate_kind="" deactivate_id="" vgremove_kind="" vgremove_id=""
  local pvremove_kind="" pvremove_id=""
  if [[ -n "$vg_row" ]]; then
    [[ "$phase_rank" -ge 2 ]] || return 2
    local shape="vg-only"
    if [[ -n "$lv_row" ]]; then
      [[ "$phase_rank" -ge 3 ]] || return 2
      shape="vg-pool"
    else
      [[ "$phase_rank" == 2 ]] || return 2
    fi
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" pv-remove "$device")" || return 2
    read -r status_kind _ _ <<<"$status_output"
    [[ "$status_kind" == none ]] || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-remove "$vg")" || return 2
    read -r vgremove_kind vgremove_id _ <<<"$status_output"
    [[ "$vgremove_kind" != completed ]] || return 2
    status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-deactivate "$vg")" || return 2
    read -r deactivate_kind deactivate_id _ <<<"$status_output"
    if [[ "$deactivate_kind" != completed ]]; then
      local attempt_id="" activation_state="" deactivate_lv="" deactivate_needed=0
      [[ "$shape" == vg-pool ]] && deactivate_lv="$pool"
      if [[ "$deactivate_kind" == pending ]]; then
        attempt_id="$deactivate_id"
        _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
        activation_state="$(_o3k_teardown_activation_state "$vg" "$deactivate_lv")" || return 2
        [[ "$activation_state" == active ]] && deactivate_needed=1
      else
        _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
        # Reject malformed/foreign activation state before any new mutation or record.
        activation_state="$(_o3k_teardown_activation_state "$vg" "$deactivate_lv")" || return 2
        [[ "$activation_state" == active || "$activation_state" == inactive ]] || return 2
        o3k_storage_fault teardown-vg-deactivate-before-intent || return 2
        attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
          vg-deactivate "$vg" "$phase" "$phase")" || return 2
        o3k_storage_fault teardown-vg-deactivate-after-intent || return 2
        _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
        deactivate_needed=1
      fi
      if (( deactivate_needed )); then
        vgchange --yes -an "$vg" >/dev/null || return 2
        o3k_storage_fault teardown-vg-deactivate-after-mutation || return 2
        _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
      fi
      _o3k_teardown_activation_inactive "$vg" "$deactivate_lv" || return 2
      _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
      o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
        "$phase" observed "vg-deactivated" || return 2
      o3k_update_storage_transaction "$tx_file" "$phase" "$attempt_id" || return 2
      o3k_storage_fault teardown-vg-deactivate-after-record || return 2
    fi
    local attempt_id=""
    o3k_storage_fault teardown-vg-remove-before-intent || return 2
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
    if [[ "$vgremove_kind" == pending ]]; then
      attempt_id="$vgremove_id"
    else
      attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
        vg-remove "$vg" "$phase" "$phase")" || return 2
      o3k_storage_fault teardown-vg-remove-after-intent || return 2
      _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" "$shape" || return 2
    fi
    vgremove --yes "$vg" >/dev/null || return 2
    o3k_storage_fault teardown-vg-remove-after-mutation || return 2
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" pv-only || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      "$phase" observed "vg-removed" || return 2
    o3k_update_storage_transaction "$tx_file" "$phase" "$attempt_id" || return 2
    o3k_storage_fault teardown-vg-remove-after-record || return 2
    vg_row=""
    lv_row=""
    pv_row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "$device")" || return 2
  else
    # VG absent. If this transaction recorded a VG, only a durable cleanup
    # intent/record may explain its absence.
    _o3k_teardown_lvs_absent "$vg" || return 2
    if [[ "$phase_rank" -ge 2 ]]; then
      status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-remove "$vg")" || return 2
      read -r vgremove_kind status_id status_seq <<<"$status_output"
      status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-deactivate "$vg")" || return 2
      read -r deactivate_kind _ _ <<<"$status_output"
      [[ "$deactivate_kind" == completed ]] || return 2
      case "$vgremove_kind" in
        completed) ;;
        pending)
          _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" pv-only || return 2
          o3k_storage_attempt_record "$tx_dir" "$status_id" "$transaction_id" \
            "$phase" observed "vg-removed" || return 2
          o3k_update_storage_transaction "$tx_file" "$phase" "$status_id" || return 2
          ;;
        *) return 2 ;;
      esac
    fi
  fi

  if [[ "$phase_rank" == 0 ]]; then
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" absent || return 2
    return 0
  fi
  status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" pv-remove "$device")" || return 2
  read -r pvremove_kind status_id status_seq <<<"$status_output"
  pvremove_id="$status_id"
  pv_row="$(o3k_lvm_json_optional_single_row pv pv_name,vg_name,pv_uuid --devices "$device")" || return 2
  if [[ -n "$pv_row" ]]; then
    [[ "$phase_rank" -ge 1 ]] || return 2
    if [[ "$phase_rank" -ge 2 ]]; then
      status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-remove "$vg")" || return 2
      read -r vgremove_kind _ _ <<<"$status_output"
      [[ "$vgremove_kind" == completed ]] || return 2
    fi
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" pv-only || return 2
    [[ "$pvremove_kind" != completed ]] || return 2
    local attempt_id=""
    o3k_storage_fault teardown-pv-remove-before-intent || return 2
    if [[ "$pvremove_kind" == pending ]]; then
      attempt_id="$pvremove_id"
    else
      attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" \
        pv-remove "$device" "$phase" "$phase")" || return 2
      o3k_storage_fault teardown-pv-remove-after-intent || return 2
    fi
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" pv-only || return 2
    pvremove --yes "$device" >/dev/null || return 2
    o3k_storage_fault teardown-pv-remove-after-mutation || return 2
    _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" absent || return 2
    o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" \
      "$phase" observed "pv-removed" || return 2
    o3k_update_storage_transaction "$tx_file" "$phase" "$attempt_id" || return 2
    o3k_storage_fault teardown-pv-remove-after-record || return 2
  else
    case "$pvremove_kind" in
      completed) ;;
      pending)
        if [[ "$phase_rank" -ge 2 ]]; then
          status_output="$(_o3k_teardown_status "$tx_dir" "$transaction_id" "$phase" vg-remove "$vg")" || return 2
          read -r vgremove_kind _ _ <<<"$status_output"
          [[ "$vgremove_kind" == completed ]] || return 2
        fi
        _o3k_teardown_partial_check "$config_dir" "$device" "$vg" "$pool" "$namespace" absent || return 2
        o3k_storage_attempt_record "$tx_dir" "$status_id" "$transaction_id" \
          "$phase" observed "pv-removed" || return 2
        o3k_update_storage_transaction "$tx_file" "$phase" "$status_id" || return 2
        ;;
      none)
        [[ "$phase_rank" == 0 ]] || return 2
        ;;
      *) return 2 ;;
    esac
  fi
  return 0
}

o3k_storage_transaction_verify() {
  local tx_dir="$1" raw_device="$2" vg="$3" pool="$4" require_scope="${5:-0}"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local transaction_id installation_id site_id artifact_sha256 device device_dev_t device_sysfs_path device_identity
  local tx_output field
  tx_output="$(o3k_storage_py tx-fields "$storage_transaction")" || return 2
  local pv_uuid="" vg_uuid="" pool_uuid=""
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      site_id) site_id="${field#*=}" ;;
      artifact_sha256) artifact_sha256="${field#*=}" ;;
      device) device="${field#*=}" ;;
      device_dev_t) device_dev_t="${field#*=}" ;;
      device_sysfs_path) device_sysfs_path="${field#*=}" ;;
      device_identity) device_identity="${field#*=}" ;;
      pv_uuid) pv_uuid="${field#*=}" ;;
      vg_uuid) vg_uuid="${field#*=}" ;;
      pool_uuid) pool_uuid="${field#*=}" ;;
    esac
  done <<<"$tx_output"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ ]] || return 2
  [[ "$device" == "$raw_device" ]] || return 2
  local config_dir identity_output identity_values=()
  config_dir="$(cd -- "$tx_dir/../.." 2>/dev/null && pwd)" || return 2
  identity_output="$(o3k_storage_identity_values "$config_dir/installation-identity.json")" || return 2
  mapfile -t identity_values <<<"$identity_output"
  [[ "${#identity_values[@]}" == 3 && "${identity_values[0]}" == "$installation_id" \
    && "${identity_values[1]}" == "$site_id" && "${identity_values[2]}" == "$artifact_sha256" ]] || return 2
  o3k_verify_storage_device_binding "$device" "$device_dev_t" "$device_sysfs_path" "$device_identity" || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local storage_scope_tag="" pool_scope_tag="" scope_markers=""
  if scope_markers="$(o3k_storage_scope_markers "$config_dir" "${O3K_STORAGE_NAMESPACE:-o3k}")"; then
    storage_scope_tag="${scope_markers%%$'\n'*}"
    pool_scope_tag="${scope_markers##*$'\n'}"
  elif [[ "$require_scope" == 1 ]]; then
    return 2
  fi
  local observed_vg_tags observed_pool_tags
  observed_vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
  o3k_storage_tags_exact "$observed_vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" "$require_scope" || return 2
  observed_pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  o3k_storage_tags_exact "$observed_pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" "$require_scope" || return 2
  o3k_valid_lvm_uuid "$pv_uuid" || return 2
  o3k_valid_lvm_uuid "$vg_uuid" || return 2
  o3k_valid_lvm_uuid "$pool_uuid" || return 2
  local pv_row pv_name pv_vg observed_pv_uuid
  pv_row="$(o3k_lvm_json_single_row pv pv_name,vg_name,pv_uuid --devices "$raw_device")" || return 2
  IFS=$'\x1f' read -r pv_name pv_vg observed_pv_uuid <<<"$pv_row"
  [[ "$observed_pv_uuid" != *$'\x1f'* && "$pv_name" == "$raw_device" && "$pv_vg" == "$vg" && "$observed_pv_uuid" == "$pv_uuid" ]] || return 2
  local vg_row observed_vg_uuid vg_pv_count
  vg_row="$(o3k_lvm_json_single_row vg vg_uuid,pv_count --select "vg_name=${vg}")" || return 2
  IFS=$'\x1f' read -r observed_vg_uuid vg_pv_count <<<"$vg_row"
  [[ "$vg_pv_count" != *$'\x1f'* && "$observed_vg_uuid" == "$vg_uuid" && "$vg_pv_count" == 1 ]] || return 2
  local vg_member_row vg_member
  vg_member_row="$(o3k_lvm_json_single_row pv pv_name --select "vg_name=${vg}")" || return 2
  IFS=$'\x1f' read -r vg_member <<<"$vg_member_row"
  [[ "$vg_member" == "$raw_device" ]] || return 2
  local pool_row observed_pool_name observed_pool_vg observed_pool_uuid pool_attr
  pool_row="$(o3k_lvm_json_single_row lv lv_name,vg_name,lv_uuid,lv_attr --select "vg_name=${vg}")" || return 2
  IFS=$'\x1f' read -r observed_pool_name observed_pool_vg observed_pool_uuid pool_attr <<<"$pool_row"
  [[ "$pool_attr" != *$'\x1f'* && "$observed_pool_name" == "$pool" && "$observed_pool_vg" == "$vg" \
    && "$observed_pool_uuid" == "$pool_uuid" && "${pool_attr:0:1}" == t ]] || return 2
}

# Locked durable ownership-tag helper (ADR-0193 §3.2). Writes an intent,
# rechecks the live device/binding inside the lock, applies only the exact
# recorded scope tags through vgchange/lvchange, performs read-only
# post-observation, and writes the observation record.
o3k_storage_transaction_apply_scope_tags() {
  local config_dir="$1" namespace="${2:-o3k}"
  local storage_dir="$config_dir/storage"
  local tx_dir="$storage_dir/.transaction"
  local lock="$tx_dir/o3k-storage-transaction.lock"
  o3k_storage_transaction_dir_prepare "$storage_dir" 0 || return 2
  local lock_acquired=0 lock_rc=0
  if [[ -z "${O3K_STORAGE_LOCK_IN:-}" || -z "${O3K_STORAGE_LOCK_PID:-}" ]]; then
    o3k_storage_transaction_lock_acquire "$lock" existing || lock_rc=$?
    if [[ "$lock_rc" == 3 ]]; then return 3; elif [[ "$lock_rc" != 0 ]]; then return 2; fi
    lock_acquired=1
  fi
  local body_rc=0
  _o3k_scope_tags_body "$config_dir" "$namespace" || body_rc=$?
  if [[ "$lock_acquired" == 1 ]]; then
    o3k_storage_transaction_release
  fi
  return "$body_rc"
}

_o3k_scope_tags_body() {
  local config_dir="$1" namespace="${2:-o3k}"
  local tx_dir="$config_dir/storage/.transaction"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local identity="$config_dir/installation-identity.json"
  local ownership_key="$config_dir/storage/ownership.key"
  local tx_output field
  local transaction_id="" installation_id="" site_id="" artifact="" device="" device_dev_t="" device_sysfs_path="" device_identity="" vg="" pool="" phase=""
  tx_output="$(o3k_storage_py tx-fields "$storage_transaction")" || return 2
  while IFS= read -r field; do
    [[ "$field" == *=* ]] || return 2
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      installation_id) installation_id="${field#*=}" ;;
      site_id) site_id="${field#*=}" ;;
      artifact_sha256) artifact="${field#*=}" ;;
      device) device="${field#*=}" ;;
      device_dev_t) device_dev_t="${field#*=}" ;;
      device_sysfs_path) device_sysfs_path="${field#*=}" ;;
      device_identity) device_identity="${field#*=}" ;;
      vg) vg="${field#*=}" ;;
      pool) pool="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
    esac
  done <<<"$tx_output"
  [[ "$phase" == pool-created || "$phase" == owned ]] || return 2
  local identity_output identity_values=()
  identity_output="$(o3k_storage_identity_values "$identity")" || return 2
  mapfile -t identity_values <<<"$identity_output"
  [[ "${#identity_values[@]}" == 3 && "${identity_values[0]}" == "$installation_id" \
    && "${identity_values[1]}" == "$site_id" && "${identity_values[2]}" == "$artifact" ]] || return 2
  local tx_tags storage_tx_tag storage_inst_tag
  tx_tags="$(o3k_storage_transaction_tags "$transaction_id" "$installation_id")" || return 2
  storage_tx_tag="${tx_tags%%$'\n'*}"
  storage_inst_tag="${tx_tags##*$'\n'}"
  local markers storage_scope_tag pool_scope_tag
  markers="$(o3k_storage_scope_markers "$config_dir" "$namespace")" || return 2
  storage_scope_tag="${markers%%$'\n'*}"
  pool_scope_tag="${markers##*$'\n'}"
  o3k_verify_storage_device_binding "$device" "$device_dev_t" "$device_sysfs_path" "$device_identity" || return 2
  local vg_tags pool_tags
  vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
  pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 0 || return 2
  o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 0 || return 2
  local vg_has_scope=0 pool_has_scope=0
  [[ ",${vg_tags}," == *",${storage_scope_tag},"* ]] && vg_has_scope=1
  [[ ",${pool_tags}," == *",${pool_scope_tag},"* ]] && pool_has_scope=1
  if [[ "$phase" == owned ]]; then
    o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 1 || return 2
    o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 1 || return 2
    return 0
  fi
  if [[ "$vg_has_scope" == 1 && "$pool_has_scope" == 1 ]]; then
    o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 1 || return 2
    o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 1 || return 2
    if o3k_storage_py observation-present "$tx_dir" "$transaction_id" "$phase"; then
      return 0
    fi
  fi
  o3k_storage_fault tag-before-intent || return 2
  local attempt_id
  attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" scope-tag "$vg/$pool" "$phase" "$phase")" || return 2
  o3k_storage_fault tag-after-intent || return 2
  o3k_verify_storage_device_binding "$device" "$device_dev_t" "$device_sysfs_path" "$device_identity" || return 2
  vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
  pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 0 || return 2
  o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 0 || return 2
  vg_has_scope=0; pool_has_scope=0
  [[ ",${vg_tags}," == *",${storage_scope_tag},"* ]] && vg_has_scope=1
  [[ ",${pool_tags}," == *",${pool_scope_tag},"* ]] && pool_has_scope=1
  if [[ "$vg_has_scope" == 0 ]]; then
    vgchange --addtag "$storage_scope_tag" "$vg" >/dev/null || return 2
  fi
  if [[ "$pool_has_scope" == 0 ]]; then
    lvchange --addtag "$pool_scope_tag" "$vg/$pool" >/dev/null || return 2
  fi
  o3k_storage_fault tag-after-mutation || return 2
  vg_tags="$(o3k_lvm_json_single_row vg vg_tags --select "vg_name=${vg}")" || return 2
  pool_tags="$(o3k_lvm_json_single_row lv lv_tags --select "vg_name=${vg} && lv_name=${pool}")" || return 2
  o3k_storage_tags_exact "$vg_tags" vg "$storage_tx_tag" "$storage_inst_tag" "$storage_scope_tag" 1 || return 2
  o3k_storage_tags_exact "$pool_tags" pool "$storage_tx_tag" "$storage_inst_tag" "$pool_scope_tag" 1 || return 2
  o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" "$phase" observed "scope-tags=$vg,$pool" || return 2
  o3k_update_storage_transaction "$storage_transaction" "$phase" "$attempt_id" || return 2
  o3k_storage_fault tag-after-record || return 2
  return 0
}

o3k_storage_transaction_own() {
  local tx_dir="${O3K_STORAGE_TX_DIR:-$1}"
  local raw_device="$2" vg="$3" pool="$4"
  local storage_dir
  storage_dir="$(dirname -- "$tx_dir")"
  o3k_storage_transaction_dir_prepare "$storage_dir" 0 || return 2
  local lock="$tx_dir/o3k-storage-transaction.lock"
  local lock_acquired=0 lock_rc=0
  if [[ -z "${O3K_STORAGE_LOCK_IN:-}" || -z "${O3K_STORAGE_LOCK_PID:-}" ]]; then
    o3k_storage_transaction_lock_acquire "$lock" existing || lock_rc=$?
    if [[ "$lock_rc" == 3 ]]; then return 3; elif [[ "$lock_rc" != 0 ]]; then return 2; fi
    lock_acquired=1
  fi
  local body_rc=0
  _o3k_own_body "$tx_dir" "$raw_device" "$vg" "$pool" || body_rc=$?
  if [[ "$lock_acquired" == 1 ]]; then
    o3k_storage_transaction_release
  fi
  return "$body_rc"
}

_o3k_own_body() {
  local tx_dir="$1" raw_device="$2" vg="$3" pool="$4"
  local storage_transaction="$tx_dir/o3k-storage-transaction"
  local transaction_id="${O3K_STORAGE_TRANSACTION_ID:-}"
  o3k_storage_transaction_verify "$tx_dir" "$raw_device" "$vg" "$pool" 1 || return 2
  local tx_output field phase=""
  tx_output="$(o3k_storage_py tx-fields "$storage_transaction")" || return 2
  while IFS= read -r field; do
    case "${field%%=*}" in
      transaction_id) transaction_id="${field#*=}" ;;
      phase) phase="${field#*=}" ;;
    esac
  done <<<"$tx_output"
  [[ "$transaction_id" =~ ^[0-9a-f]{64}$ && "$phase" =~ ^(pool-created|owned)$ ]] || return 2
  if [[ "$phase" == owned ]]; then
    o3k_storage_fault owned
    return 0
  fi
  local attempt_id
  attempt_id="$(o3k_storage_attempt_begin "$tx_dir" "$transaction_id" scope-handoff "$vg/$pool" owned)" || return 2
  o3k_storage_attempt_record "$tx_dir" "$attempt_id" "$transaction_id" owned observed "sole-pv=$raw_device sole-thin-pool=$vg/$pool" || return 2
  o3k_update_storage_transaction "$storage_transaction" owned "$attempt_id" || return 2
  o3k_storage_fault owned
  return 0
}

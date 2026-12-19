"""Shared fail-closed validation of captured EA storage ownership evidence."""
import hashlib
import json
import re


class EvidenceError(Exception):
    pass


def fail(message):
    raise EvidenceError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def extract_block(text, begin, end, required=True):
    begin_marker = begin + "\n"
    end_marker = end
    if begin_marker not in text:
        if required:
            fail(f"missing {begin} block")
        return None
    if text.count(begin_marker) != 1:
        fail(f"duplicate {begin} block")
    raw = text.split(begin_marker, 1)[1]
    if end_marker not in raw:
        fail(f"unterminated {begin} block")
    value, trailing = raw.split(end_marker, 1)
    if end_marker in trailing:
        fail(f"duplicate {begin} block")
    return value


def posture_lines(text):
    files = {}
    directories = {}
    for line in text.splitlines():
        if line.startswith("posture "):
            parts = line.split(maxsplit=2)
            if len(parts) != 3:
                fail("malformed posture line")
            files[parts[1]] = parts[2]
        elif line.startswith("posture_dir "):
            parts = line.split(maxsplit=2)
            if len(parts) != 3:
                fail("malformed directory posture line")
            directories[parts[1]] = parts[2]
    return files, directories


def check_posture(entries, path, kind, mode, owner, label):
    value = entries.get(path)
    if value is None:
        fail(f"missing {label} posture")
    if kind == "directory":
        if not value.startswith("directory "):
            fail(f"{label} is not a directory")
        tail = value[len("directory "):].split()
    else:
        if not value.startswith("regular file "):
            fail(f"{label} is not a regular file")
        tail = value[len("regular file "):].split()
    if len(tail) != 3:
        fail(f"{label} posture is malformed")
    _size, observed_mode, observed_owner = tail
    if observed_mode != mode or observed_owner != owner:
        fail(f"{label} posture mismatch")


def check_file_size(entries, path, minimum, maximum, label):
    value = entries.get(path)
    if value is None:
        fail(f"missing {label} posture")
    if not value.startswith("regular file "):
        fail(f"{label} is not a regular file")
    tail = value[len("regular file "):].split()
    if len(tail) != 3:
        fail(f"{label} posture is malformed")
    try:
        size = int(tail[0])
    except ValueError:
        fail(f"{label} size is malformed")
    if size < minimum or size > maximum:
        fail(f"{label} size is out of bounds")


def native_uuid(value):
    return isinstance(value, str) and re.fullmatch(
        r"[A-Za-z0-9!#]{6}(?:-[A-Za-z0-9!#]{4}){5}-[A-Za-z0-9!#]{6}", value
    ) is not None


def load_json(raw, label):
    try:
        value = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, TypeError) as error:
        fail(f"{label} is malformed: {error}")
    if not isinstance(value, dict):
        fail(f"{label} is not an object")
    return value


def kv_lines(text, begin, end=None):
    if end is not None:
        raw = extract_block(text, begin, end)
    else:
        if begin + "\n" not in text:
            fail(f"missing {begin} marker")
        raw = text.split(begin + "\n", 1)[1]
    result = {}
    for line in raw.splitlines():
        if not line:
            continue
        if "=" not in line:
            fail(f"malformed {begin} line")
        key, value = line.split("=", 1)
        if key in result:
            fail(f"duplicate {begin} key")
        result[key] = value
    return result


def field_values(text):
    values = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("posture"):
            key, value = line.split("=", 1)
            if re.fullmatch(r"[a-z0-9_]+", key):
                values[key] = value
    return values


def validate_ownership_state(text, expected_artifact, expected_vg=None, expected_pool=None):
    """Validate projection, transaction, and claimed posture embedded in state."""
    files, directories = posture_lines(text)
    check_posture(
        files,
        "/etc/o3k/storage/o3k-storage-scope-v1.json",
        "file",
        "640",
        "root:o3k",
        "storage scope projection",
    )
    check_posture(
        files,
        "/etc/o3k/storage/ownership.key",
        "file",
        "600",
        "root:root",
        "storage ownership key",
    )
    check_posture(
        files,
        "/etc/o3k/storage/o3k-storage.env",
        "file",
        "600",
        "root:root",
        "storage environment",
    )
    check_posture(
        files,
        "/etc/o3k/storage/.transaction/o3k-storage-transaction",
        "file",
        "600",
        "root:root",
        "storage transaction",
    )
    check_posture(
        files,
        "/etc/o3k/storage/.transaction/o3k-storage-transaction.lock",
        "file",
        "600",
        "root:root",
        "storage transaction lock",
    )
    check_posture(
        files,
        "/etc/o3k/installation-identity.json",
        "file",
        "644",
        "root:root",
        "installation identity",
    )
    check_posture(
        files,
        "/etc/o3k/installation-local.key",
        "file",
        "644",
        "root:root",
        "installation trust anchor",
    )
    check_file_size(files, "/etc/o3k/installation-identity.json", 2, 16 * 1024, "installation identity")
    check_file_size(files, "/etc/o3k/installation-local.key", 32, 32, "installation trust anchor")
    check_file_size(files, "/etc/o3k/storage/ownership.key", 64, 64, "storage ownership key")
    check_posture(
        files,
        "/etc/o3k/.o3k-config-files",
        "file",
        "600",
        "root:root",
        "configuration ownership ledger",
    )
    check_posture(
        directories,
        "/etc/o3k/storage/.transaction",
        "directory",
        "700",
        "root:root",
        "storage transaction directory",
    )

    identity = load_json(
        extract_block(text, "installation_identity_begin", "installation_identity_end"),
        "installation identity",
    )
    if set(identity) != {"payload", "verification_key", "signature"}:
        fail("installation identity envelope has missing or unexpected fields")
    payload = identity.get("payload")
    expected_payload_keys = {
        "format",
        "profile",
        "authority",
        "backend",
        "installation_id",
        "site_id",
        "release_version",
        "release_artifact_sha256",
        "data_root",
        "config_root",
        "data_root_device",
        "data_root_inode",
        "config_root_device",
        "config_root_inode",
    }
    if not isinstance(payload, dict) or set(payload) != expected_payload_keys:
        fail("installation identity payload has missing or unexpected fields")
    for key, wanted in (
        ("format", "o3k-installation-identity-v1"),
        ("profile", "early-access-v1"),
        ("authority", "installation-local"),
        ("backend", "postgresql"),
    ):
        if payload.get(key) != wanted:
            fail(f"installation identity has unsupported {key}")
    installation_id = payload.get("installation_id")
    site_id = payload.get("site_id")
    artifact = payload.get("release_artifact_sha256")
    canonical_uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    if not isinstance(installation_id, str) or re.fullmatch(canonical_uuid, installation_id) is None:
        fail("invalid installation_id")
    if not isinstance(site_id, str) or re.fullmatch(canonical_uuid, site_id) is None:
        fail("invalid site_id")
    release_version = payload.get("release_version")
    if (
        not isinstance(release_version, str)
        or not (1 <= len(release_version) <= 128)
        or any(
            not (c.isascii() and (c.isalnum() or c in "._+-:"))
            for c in release_version
        )
    ):
        fail("invalid release_version")
    if not isinstance(artifact, str) or re.fullmatch(r"[0-9a-f]{64}", artifact) is None:
        fail("invalid release artifact digest")
    if artifact != expected_artifact:
        fail("installation identity artifact mismatch")
    for key in ("data_root", "config_root"):
        value = payload.get(key)
        if (
            not isinstance(value, str)
            or not (2 <= len(value) <= 512)
            or not value.startswith("/")
            or value.endswith("/")
            or "//" in value
            or any(not (0x21 <= ord(c) <= 0x7E) for c in value)
            or any(part in ("", ".", "..") for part in value.split("/")[1:])
        ):
            fail(f"invalid installation identity {key}")
    for key in ("data_root_device", "data_root_inode", "config_root_device", "config_root_inode"):
        value = payload.get(key)
        if type(value) is not int or value < 0 or value > 2**64 - 1:
            fail(f"invalid installation identity {key}")
    if not isinstance(identity.get("verification_key"), str) or re.fullmatch(
        r"[0-9a-f]{64}", identity["verification_key"]
    ) is None:
        fail("invalid identity verification key")
    if not isinstance(identity.get("signature"), str) or re.fullmatch(
        r"[0-9a-f]{128}", identity["signature"]
    ) is None:
        fail("invalid identity signature")

    projection = load_json(
        extract_block(text, "storage_scope_projection_begin", "storage_scope_projection_end"),
        "storage scope projection",
    )
    top_keys = {
        "schema",
        "transaction_id",
        "installation_id",
        "site_id",
        "release_artifact_sha256",
        "device",
        "pv",
        "volume_group",
        "thin_pool",
        "markers",
        "membership",
    }
    if set(projection) != top_keys:
        fail("scope projection has missing or unexpected fields")
    if projection["schema"] != "o3k-storage-scope-v1":
        fail("scope projection schema mismatch")
    transaction_id = projection["transaction_id"]
    if not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{64}", transaction_id) is None:
        fail("invalid transaction_id")
    if projection["installation_id"] != installation_id or projection["site_id"] != site_id:
        fail("scope projection identity mismatch")
    if projection["release_artifact_sha256"] != expected_artifact:
        fail("scope projection artifact mismatch")

    def exact_object(value, keys, label):
        if not isinstance(value, dict) or set(value) != set(keys):
            fail(f"{label} malformed")
        return value

    device = exact_object(
        projection["device"],
        ("path", "dev_t", "sysfs_path", "identity_kind", "identity_value"),
        "scope device",
    )
    pv = exact_object(projection["pv"], ("name", "uuid", "vg_uuid"), "scope PV")
    vg = exact_object(
        projection["volume_group"], ("name", "uuid", "type", "pv_count"), "scope VG"
    )
    pool = exact_object(
        projection["thin_pool"], ("name", "uuid", "vg_uuid", "type"), "scope thin pool"
    )
    markers = exact_object(
        projection["markers"],
        ("storage_scope", "pool_scope", "transaction_tag", "installation_tag"),
        "scope markers",
    )
    membership = exact_object(
        projection["membership"], ("sole_pv", "sole_thin_pool"), "scope membership"
    )
    if not re.fullmatch(r"/dev/[A-Za-z0-9._+:-]+", device["path"]) or ".." in device["path"]:
        fail("invalid scope device path")
    if not re.fullmatch(r"[0-9]+:[0-9]+", device["dev_t"]):
        fail("invalid scope device dev_t")
    if not isinstance(device["sysfs_path"], str) or not re.fullmatch(
        r"/sys/[^\x00-\x20\x7f]+", device["sysfs_path"]
    ) or any(part in ("", ".", "..") for part in device["sysfs_path"].split("/")[2:]):
        fail("invalid scope sysfs_path")
    if device["identity_kind"] not in ("ID_SERIAL", "ID_WWN"):
        fail("invalid scope identity_kind")
    if not isinstance(device["identity_value"], str) or not (1 <= len(device["identity_value"]) <= 256) or any(
        not (0x21 <= ord(c) <= 0x7E) for c in device["identity_value"]
    ):
        fail("invalid scope identity_value")
    if pv["name"] != device["path"] or not native_uuid(pv["uuid"]) or not native_uuid(pv["vg_uuid"]):
        fail("invalid scope PV binding")
    if vg["type"] != "vg" or not native_uuid(vg["uuid"]) or isinstance(vg["pv_count"], bool) or vg["pv_count"] != 1:
        fail("invalid scope VG binding")
    if not isinstance(vg["name"], str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", vg["name"]):
        fail("invalid scope VG name")
    if pool["type"] != "thin-pool" or not native_uuid(pool["uuid"]) or not native_uuid(pool["vg_uuid"]):
        fail("invalid scope thin-pool binding")
    if not isinstance(pool["name"], str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", pool["name"]):
        fail("invalid scope thin-pool name")
    if pv["vg_uuid"] != vg["uuid"] or pool["vg_uuid"] != vg["uuid"] or vg["name"] == pool["name"]:
        fail("inconsistent scope VG UUID binding")
    if membership["sole_pv"] is not True or membership["sole_thin_pool"] is not True:
        fail("invalid scope sole membership")
    if not (
        isinstance(markers["storage_scope"], str)
        and re.fullmatch(r"o3k_storage_[0-9a-f]{64}", markers["storage_scope"])
        and isinstance(markers["pool_scope"], str)
        and re.fullmatch(r"o3k_pool_[0-9a-f]{64}", markers["pool_scope"])
        and markers["transaction_tag"] == "o3k_tx_" + transaction_id
        and markers["installation_tag"]
        == "o3k_inst_" + hashlib.sha256(installation_id.encode()).hexdigest()
    ):
        fail("scope marker binding mismatch")

    transaction_raw = extract_block(
        text, "storage_transaction_record_begin", "storage_transaction_record_end"
    ).strip()
    transaction_lines = transaction_raw.splitlines()
    if not transaction_lines or transaction_lines[0] != "o3k-storage-transaction-v2":
        fail("storage transaction header mismatch")
    canonical_fields = [
        "artifact_sha256",
        "installation_id",
        "site_id",
        "transaction_id",
        "device",
        "device_dev_t",
        "device_sysfs_path",
        "device_identity",
        "vg",
        "pool",
        "phase",
        "pv_uuid",
        "vg_uuid",
        "pool_uuid",
        "attempt_id",
        "attempt_seq",
    ]
    tx = {}
    observed_order = []
    for line in transaction_lines[1:]:
        if "=" not in line:
            fail("malformed storage transaction line")
        key, value = line.split("=", 1)
        if key in tx:
            fail("duplicate storage transaction field")
        tx[key] = value
        observed_order.append(key)
    if observed_order != canonical_fields:
        fail("storage transaction fields are missing, extra, or out of order")
    if (
        tx.get("phase") != "owned"
        or tx.get("artifact_sha256") != expected_artifact
        or tx.get("installation_id") != installation_id
        or tx.get("site_id") != site_id
        or re.fullmatch(r"[0-9a-f]{64}", tx.get("transaction_id", "")) is None
        or tx.get("transaction_id") != transaction_id
        or re.fullmatch(r"/dev/[A-Za-z0-9._+:-]+", tx.get("device", "")) is None
        or tx.get("device") != device["path"]
        or tx.get("device_dev_t") != device["dev_t"]
        or tx.get("device_sysfs_path") != device["sysfs_path"]
        or tx.get("device_identity") != device["identity_kind"] + "=" + device["identity_value"]
        or tx.get("vg") != vg["name"]
        or tx.get("pool") != pool["name"]
        or not native_uuid(tx.get("pv_uuid"))
        or not native_uuid(tx.get("vg_uuid"))
        or not native_uuid(tx.get("pool_uuid"))
        or tx.get("pv_uuid") != pv["uuid"]
        or tx.get("vg_uuid") != vg["uuid"]
        or tx.get("pool_uuid") != pool["uuid"]
        or re.fullmatch(r"[0-9a-f]{16}", tx.get("attempt_id", "")) is None
        or re.fullmatch(r"[1-9][0-9]*", tx.get("attempt_seq", "")) is None
    ):
        fail("storage transaction/projection mismatch")

    values = field_values(text)
    if "observed_installation_id" in values and values["observed_installation_id"] != installation_id:
        fail("observed installation identity mismatch")
    if "observed_site_id" in values and values["observed_site_id"] != site_id:
        fail("observed site identity mismatch")
    if "observed_identity_artifact_sha256" in values and values["observed_identity_artifact_sha256"] != expected_artifact:
        fail("observed identity artifact mismatch")

    storage = kv_lines(text, "storage_scope_begin", "storage_scope_end")
    env = {}
    for line in text.splitlines():
        if line.startswith("O3K_STORAGE_") and "=" in line and "storage_scope_begin" not in line:
            key, value = line.split("=", 1)
            env.setdefault(key, value)
    for key, value in storage.items():
        env[key] = value
    if expected_vg is not None and vg["name"] != expected_vg:
        fail("projection VG differs from observed install")
    if expected_pool is not None and pool["name"] != expected_pool:
        fail("projection thin pool differs from observed install")
    if expected_vg is not None and env.get("O3K_STORAGE_VOLUME_GROUP") != expected_vg:
        fail("storage environment VG mismatch")
    if expected_pool is not None and env.get("O3K_STORAGE_THIN_POOL") != expected_pool:
        fail("storage environment thin-pool mismatch")
    if vg["name"] != expected_vg and expected_vg is None:
        pass
    if expected_vg is not None:
        if env.get("O3K_STORAGE_NAMESPACE") != "o3k":
            fail("storage environment namespace mismatch")
        if env.get("O3K_STORAGE_INSTALLATION_ID_FILE") != "/etc/o3k/installation-identity.json":
            fail("storage environment identity binding mismatch")
        if env.get("O3K_STORAGE_OWNERSHIP_KEY_FILE") != "/etc/o3k/storage/ownership.key":
            fail("storage environment ownership key binding mismatch")

    expected_storage_tag = values.get("expected_storage_tag")
    expected_pool_tag = values.get("expected_pool_tag")
    if not expected_storage_tag or not expected_pool_tag:
        fail("expected scope tags were not captured")
    if markers["storage_scope"] != expected_storage_tag:
        fail("projection storage marker does not match owned installation scope")
    if markers["pool_scope"] != expected_pool_tag:
        fail("projection pool marker does not match owned installation scope")
    observed_vg = values.get("observed_vg_tags", "").split(",") if values.get("observed_vg_tags") else []
    observed_pool = values.get("observed_pool_tags", "").split(",") if values.get("observed_pool_tags") else []
    required_vg_tags = {expected_storage_tag, markers["transaction_tag"], markers["installation_tag"]}
    required_pool_tags = {expected_pool_tag, markers["transaction_tag"], markers["installation_tag"]}
    if not required_vg_tags.issubset(set(observed_vg)):
        fail("observed VG tags lack transaction/scope ownership markers")
    if not required_pool_tags.issubset(set(observed_pool)):
        fail("observed thin-pool tags lack transaction/scope ownership markers")
    return projection

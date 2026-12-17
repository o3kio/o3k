#!/usr/bin/env bash
# Reproducible local fake-harness measurement for bounded host commands.
#
# Drives the production HostNetworkManager (which uses the shared
# o3k-host-command helper) against a stateful fake `ip` executable. Counts
# process spawns from the fake binary invocation log and measures wall-clock
# latency for bridge creation and creating/deleting N TAP ports on one host.
# This is local diagnostic/fake-harness evidence only; it is not real-host,
# datacenter, or product-profile evidence.

set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAMPLES="${O3K_MEASURE_HOST_COMMANDS_SAMPLES:-5}"
PORT_COUNTS="${O3K_MEASURE_HOST_COMMANDS_PORT_COUNTS:-1 4 16}"
ARTIFACT_DIR="${O3K_MEASURE_HOST_COMMANDS_ARTIFACT_DIR:-${ROOT_DIR}/target/measurements/host-commands}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/o3k-host-command-measure.XXXXXX")"
cleanup() {
    rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

if ! [[ "$SAMPLES" =~ ^[1-9][0-9]*$ ]]; then
    echo "O3K_MEASURE_HOST_COMMANDS_SAMPLES must be a positive integer" >&2
    exit 2
fi
for ports in $PORT_COUNTS; do
    if ! [[ "$ports" =~ ^[1-9][0-9]*$ ]]; then
        echo "O3K_MEASURE_HOST_COMMANDS_PORT_COUNTS must contain positive integers" >&2
        exit 2
    fi
done
mkdir -p "$ARTIFACT_DIR" "$WORK_DIR/bin" "$WORK_DIR/ip-state"

cat >"$WORK_DIR/bin/ip" <<'FAKE_IP'
#!/bin/bash
set -u
log="${O3K_FAKE_IP_LOG:?}"
state="${O3K_FAKE_IP_STATE:?}"
mkdir -p "$state"
printf '%s\t%s\n' "${EPOCHREALTIME:-0}" "$*" >>"$log"

detailed=0
while [[ $# -gt 0 && "$1" == -* ]]; do
    case "$1" in
        -d) detailed=1; shift ;;
        -o|-j|-4|-6) shift ;;
        *) break ;;
    esac
done

link_file() {
    printf '%s/%s' "$state" "$1"
}

read_link() {
    local file
    file="$(link_file "$1")"
    [[ -f "$file" ]] || return 1
    IFS='|' read -r LINK_KIND LINK_MAC LINK_MASTER LINK_UP LINK_ID <"$file"
}

write_link() {
    local file
    file="$(link_file "$1")"
    printf '%s|%s|%s|%s|%s\n' "$LINK_KIND" "$LINK_MAC" "$LINK_MASTER" "$LINK_UP" "$LINK_ID" >"$file"
}

print_link() {
    local name="$1"
    if [[ "$LINK_KIND" == "bridge" ]]; then
        printf '%s: %s: <BROADCAST,MULTICAST,UP> mtu 1500 state %s\n' "$LINK_ID" "$name" "$LINK_UP"
        printf '    link/ether %s brd ff:ff:ff:ff:ff:ff\n' "$LINK_MAC"
        if [[ "$detailed" == 1 ]]; then
            printf '    bridge forward_delay 1500\n'
        fi
    else
        local master=""
        if [[ -n "$LINK_MASTER" ]]; then
            master=" master $LINK_MASTER"
        fi
        printf '%s: %s: <BROADCAST,MULTICAST,UP> mtu 1500%s state %s\n' "$LINK_ID" "$name" "$master" "$LINK_UP"
        printf '    link/ether %s brd ff:ff:ff:ff:ff:ff\n' "$LINK_MAC"
        if [[ "$detailed" == 1 ]]; then
            printf '    tun type tap\n'
        fi
    fi
}

next_id() {
    local counter="$state/.counter"
    local value=0
    if [[ -f "$counter" ]]; then
        value="$(<"$counter")"
    fi
    value=$((value + 1))
    printf '%s\n' "$value" >"$counter"
    printf '%s' "$value"
}

cmd="${1:-}"
shift || true
case "$cmd" in
    link)
        sub="${1:-}"
        shift || true
        case "$sub" in
            show)
                if [[ "${1:-}" == "dev" ]]; then
                    name="${2:?interface name}"
                    if read_link "$name"; then
                        print_link "$name"
                    else
                        echo "Device \"$name\" does not exist." >&2
                        exit 1
                    fi
                else
                    for file in "$state"/*; do
                        [[ -f "$file" ]] || continue
                        [[ "$(basename "$file")" == .counter ]] && continue
                        name="$(basename "$file")"
                        read_link "$name" || continue
                        print_link "$name"
                    done
                fi
                ;;
            add)
                # link add name NAME type bridge
                if [[ "${1:-}" == "name" && "${3:-}" == "type" && "${4:-}" == "bridge" ]]; then
                    name="$2"
                    LINK_KIND=bridge
                    LINK_MAC=02:00:00:00:00:00
                    LINK_MASTER=""
                    LINK_UP=DOWN
                    LINK_ID="$(next_id)"
                    write_link "$name"
                else
                    echo "unsupported fake link add: $*" >&2
                    exit 1
                fi
                ;;
            set)
                if [[ "${1:-}" != "dev" ]]; then
                    echo "unsupported fake link set: $*" >&2
                    exit 1
                fi
                name="${2:?interface name}"
                shift 2
                if ! read_link "$name"; then
                    echo "Device \"$name\" does not exist." >&2
                    exit 1
                fi
                attr="${1:-}"
                value="${2:-}"
                case "$attr" in
                    address)
                        LINK_MAC="${value,,}"
                        write_link "$name"
                        ;;
                    master)
                        LINK_MASTER="$value"
                        write_link "$name"
                        ;;
                    up)
                        LINK_UP=UP
                        write_link "$name"
                        ;;
                    down)
                        LINK_UP=DOWN
                        write_link "$name"
                        ;;
                    name)
                        rm -f "$(link_file "$name")"
                        write_link "$value"
                        ;;
                    *)
                        ;;
                esac
                ;;
            del)
                if [[ "${1:-}" != "dev" ]]; then
                    echo "unsupported fake link del: $*" >&2
                    exit 1
                fi
                name="${2:?interface name}"
                if ! read_link "$name"; then
                    echo "Device \"$name\" does not exist." >&2
                    exit 1
                fi
                rm -f "$(link_file "$name")"
                ;;
            *)
                echo "unsupported fake link subcommand: $sub" >&2
                exit 1
                ;;
        esac
        ;;
    tuntap)
        if [[ "${1:-}" == "add" && "${2:-}" == "dev" && "${4:-}" == "mode" && "${5:-}" == "tap" ]]; then
            name="$3"
            LINK_KIND=tap
            LINK_MAC=02:00:00:00:00:00
            LINK_MASTER=""
            LINK_UP=DOWN
            LINK_ID="$(next_id)"
            write_link "$name"
        else
            echo "unsupported fake tuntap command: $*" >&2
            exit 1
        fi
        ;;
    addr)
        # The measured lifecycle does not assign addresses; accept and log.
        ;;
    *)
        echo "unsupported fake ip command: $cmd $*" >&2
        exit 1
        ;;
esac
FAKE_IP
chmod 0755 "$WORK_DIR/bin/ip"

cargo build --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p o3k-network --example measure-host-commands
BINARY="$ROOT_DIR/target/debug/examples/measure-host-commands"

: >"$WORK_DIR/samples.tsv"
for ports in $PORT_COUNTS; do
    for sample in $(seq 1 "$SAMPLES"); do
        sample_root="$WORK_DIR/ports-$ports-sample-$sample"
        sample_state="$WORK_DIR/ports-$ports-sample-$sample-ip-state"
        sample_log="$WORK_DIR/ports-$ports-sample-$sample-ip.log"
        mkdir -p "$sample_root" "$sample_state"
        : >"$sample_log"
        PATH="$WORK_DIR/bin:$PATH" \
            O3K_FAKE_IP_STATE="$sample_state" \
            O3K_FAKE_IP_LOG="$sample_log" \
            "$BINARY" "$sample_root" "$ports" | while IFS=$'\t' read -r op spawns latency; do
                printf '%s\t%s\t%s\t%s\t%s\n' "$ports" "$sample" "$op" "$spawns" "$latency" >>"$WORK_DIR/samples.tsv"
            done
        actual_calls="$(wc -l <"$sample_log" | tr -d ' ')"
        recorded_spawns="$(awk -F'\t' -v p="$ports" -v s="$sample" '$1 == p && $2 == s { sum += substr($4, index($4, "=") + 1) } END { print sum + 0 }' "$WORK_DIR/samples.tsv")"
        if [[ "$actual_calls" != "$recorded_spawns" ]]; then
            echo "spawn log mismatch for ports=$ports sample=$sample: log=$actual_calls recorded=$recorded_spawns" >&2
            exit 1
        fi
    done
done

python3 - "$WORK_DIR/samples.tsv" "$ARTIFACT_DIR" "$SAMPLES" "$PORT_COUNTS" "$ROOT_DIR" <<'PY'
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time

samples_path, artifact_dir, sample_count, port_counts_raw, root_dir = sys.argv[1:]
samples = int(sample_count)
port_counts = [int(value) for value in port_counts_raw.split()]
by_port_count = {ports: {} for ports in port_counts}
for line in open(samples_path, encoding="utf-8"):
    ports, sample, op, spawns, latency = line.strip().split("\t")
    operation = op.split("=", 1)[1]
    by_port_count.setdefault(int(ports), {}).setdefault(operation, []).append({
        "sample": int(sample),
        "spawns": int(spawns.split("=", 1)[1]),
        "latency_ns": int(latency.split("=", 1)[1]),
    })

def git_head():
    try:
        return subprocess.check_output(
            ["git", "-C", root_dir, "rev-parse", "HEAD"], text=True
        ).strip()
    except Exception:
        return None

def summarize(rows):
    latencies = sorted(row["latency_ns"] for row in rows)
    spawn_values = sorted({row["spawns"] for row in rows})
    p95_index = max(0, math.ceil(0.95 * len(latencies)) - 1)
    return {
        "spawns_per_operation": spawn_values[0] if len(spawn_values) == 1 else spawn_values,
        "samples": len(rows),
        "latency_ns": {
            "min": latencies[0],
            "median": int(statistics.median(latencies)),
            "p95": latencies[p95_index],
            "max": latencies[-1],
        },
    }

raw = {
    "artifact_type": "host-command-fake-harness-measurement",
    "issue": 1361,
    "status": "measured",
    "evidence_scope": "local-fake-harness",
    "release_eligible": False,
    "real_host_evidence": False,
    "datacenter_evidence": False,
    "profile": "fake-ip-binary",
    "sample_count": samples,
    "port_counts": port_counts,
    "git_head": git_head(),
    "environment": {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
    },
    "results": {},
    "finished_at_unix": int(time.time()),
}
for ports in port_counts:
    operations = {}
    for operation, rows in sorted(by_port_count.get(ports, {}).items()):
        record = summarize(rows)
        record["spawns_per_operation"] = {
            "total": record["spawns_per_operation"],
            "per_port": (
                record["spawns_per_operation"] / ports
                if operation in ("ports_create", "ports_delete")
                else None
            ),
        }
        operations[operation] = record
    raw["results"][str(ports)] = {"samples": samples, "operations": operations}

raw_bytes = json.dumps(raw, indent=2, sort_keys=True).encode("utf-8") + b"\n"
raw_path = os.path.join(artifact_dir, "raw.json")
with open(raw_path, "wb") as stream:
    stream.write(raw_bytes)
summary = {
    "artifact_type": "host-command-fake-harness-summary",
    "issue": 1361,
    "status": "measured",
    "evidence_scope": "local-fake-harness",
    "release_eligible": False,
    "real_host_evidence": False,
    "datacenter_evidence": False,
    "sample_count": samples,
    "port_counts": port_counts,
    "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    "results": raw["results"],
    "finished_at_unix": raw["finished_at_unix"],
}
with open(os.path.join(artifact_dir, "summary.json"), "w", encoding="utf-8") as stream:
    json.dump(summary, stream, indent=2, sort_keys=True)
    stream.write("\n")
for ports in port_counts:
    for operation, record in raw["results"][str(ports)]["operations"].items():
        latency = record["latency_ns"]
        spawns = record["spawns_per_operation"]
        print(
            f"ports={ports} {operation}: spawns={spawns['total']} "
            f"spawns_per_port={spawns['per_port']} "
            f"median_ms={latency['median'] / 1_000_000:.2f} "
            f"p95_ms={latency['p95'] / 1_000_000:.2f} "
            f"max_ms={latency['max'] / 1_000_000:.2f}"
        )
PY
cat "$ARTIFACT_DIR/summary.json"

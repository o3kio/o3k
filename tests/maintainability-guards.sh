#!/usr/bin/env bash
# Permanent regression test for the final architecture guard.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$REPO_ROOT/scripts/check-maintainability-guards.py"
PASS=0
FAIL=0
ERRORS=""
CLEANUP_FILES=()

cleanup() {
    for file in "${CLEANUP_FILES[@]}"; do
        rm -f -- "$file"
    done
    rmdir "$REPO_ROOT/tests/z_guard_fixtures" 2>/dev/null || true
}
trap cleanup EXIT

check_fixture() {
    local name="$1" expected_exit="$2" expected_pattern="$3"
    local fixture="$4" fixture_dir="$5" fixture_name="${6:-z_guard_test_fixture.rs}"
    local fixture_path="$REPO_ROOT/$fixture_dir/$fixture_name"

    printf '%s\n' "$fixture" > "$fixture_path"
    CLEANUP_FILES+=("$fixture_path")
    local rc=0 output
    output=$(python3 "$GUARD" 2>&1) || rc=$?

    if [ "$expected_exit" -eq 0 ] && [ "$rc" -eq 0 ]; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    elif [ "$expected_exit" -ne 0 ] && [ "$rc" -ne 0 ] && \
         echo "$output" | grep -qF "$expected_pattern"; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $name (expected exit $expected_exit, got $rc)"
        echo "    guard output: $(echo "$output" | tail -10)"
        FAIL=$((FAIL + 1))
        ERRORS+="  - $name: expected exit $expected_exit, got $rc\n"
    fi
    rm -f -- "$fixture_path"
}

echo "=== Maintainability Guard Regression Suite ==="
echo
echo "Test 0: maintainability inventory cfg(test) scope regression -> PASS"
python3 "$REPO_ROOT/tests/maintainability-inventory.py"
PASS=$((PASS + 1))

echo "Test 1: clean repository and approved boundaries -> PASS"
rc=0
output=$(python3 "$GUARD" 2>&1) || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "  PASS: clean repository"
    PASS=$((PASS + 1))
else
    echo "  FAIL: clean repository (got $rc)"
    echo "    guard output: $(echo "$output" | tail -10)"
    FAIL=$((FAIL + 1))
    ERRORS+="  - clean repository: expected exit 0, got $rc\n"
fi

echo "Test 2: SQL in store/domain -> FAIL"
check_fixture "SQL in store/domain" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src/domain"
echo "Test 3: SQL in store/port -> FAIL"
check_fixture "SQL in store/port" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src/port"
echo "Test 4: SQL in store/unified -> FAIL"
check_fixture "SQL in store/unified" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src/unified"
echo "Test 5: SQL in o3kd composition -> FAIL"
check_fixture "SQL in o3kd composition" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "bins/o3kd/src/composition"
echo "Test 6: SQL in Network application -> FAIL"
check_fixture "SQL in Network application" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-network/src"
echo "Test 7: SQL in Compute runtime -> FAIL"
check_fixture "SQL in Compute runtime" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "bins/o3k-compute/src"

echo "Test 8: imported SQL query -> FAIL"
check_fixture "imported SQL query" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::query;\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 8a: SQL import after blank lines reports the use line -> FAIL"
check_fixture "SQL import line number" 1 "SQL ARCHITECTURE VIOLATION: crates/o3k-kernel/src/z_guard_test_fixture.rs:3" \
    $'\n\nuse sqlx::query;\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 9: aliased SQL query -> FAIL"
check_fixture "aliased SQL query" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::query as q;\nfn z_query() { q("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 10: grouped SQL imports -> FAIL"
check_fixture "grouped SQL imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::{query, query_as, query_scalar};\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 11: grouped aliased SQL imports -> FAIL"
check_fixture "grouped aliased SQL imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::{query as q, query_as as qa};\nfn z_query() { q("SELECT 1"); }' "crates/o3k-kernel/src"

echo "Test 12: multiline grouped SQL imports -> FAIL"
check_fixture "multiline grouped SQL imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::{\n    query,\n    query_as,\n};\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"

echo "Test 12a: extended SQLx query APIs -> FAIL"
check_fixture "extended SQLx query APIs" 1 "SQL ARCHITECTURE VIOLATION" \
    $'fn z_query() {\n    sqlx::query_with("SELECT 1", ());\n    sqlx::query_as_with("SELECT 1", ());\n    sqlx::query_scalar_with("SELECT 1", ());\n    sqlx::raw_sql("DELETE FROM t");\n    let _builder = sqlx::QueryBuilder::new("SELECT 1");\n}' "crates/o3k-kernel/src"
echo "Test 12b: SQLx file and unchecked macros -> FAIL"
check_fixture "SQLx file and unchecked macros" 1 "SQL ARCHITECTURE VIOLATION" \
    $'fn z_query() {\n    sqlx::query_unchecked!("SELECT 1");\n    sqlx::query_file!("query.sql");\n    sqlx::query_file_unchecked!("query.sql");\n    sqlx::query_file_as!("query.sql");\n    sqlx::query_file_scalar_unchecked!("query.sql");\n}' "crates/o3k-kernel/src"
echo "Test 12c: extended grouped SQLx imports -> FAIL"
check_fixture "extended grouped SQLx imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::{query_with, query_as_with, query_scalar_with, raw_sql, QueryBuilder};\nfn z_query() { query_with("SELECT 1", ()); }' "crates/o3k-kernel/src"
echo "Test 12d: extended aliased SQLx imports -> FAIL"
check_fixture "extended aliased SQLx imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::raw_sql as execute_raw;\nuse sqlx::QueryBuilder as Builder;\nfn z_query() { execute_raw("DELETE FROM t"); let _ = Builder::new("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 12e: SQLx Executor import and alias -> FAIL"
check_fixture "SQLx Executor import and alias" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::Executor as DbExecutor;\nasync fn z_query(pool: &sqlx::PgPool) { pool.execute("DELETE FROM t").await.unwrap(); }' "crates/o3k-kernel/src"
echo "Test 12f: SQLx prelude Executor imports -> FAIL"
check_fixture "SQLx prelude Executor imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::prelude::Executor;\nuse sqlx::prelude::Executor as DbExecutor;\nfn z_query() { let _ = std::marker::PhantomData::<DbExecutor>; }' "crates/o3k-kernel/src"
echo "Test 12g: grouped SQLx Executor imports -> FAIL"
check_fixture "grouped SQLx Executor imports" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::{Executor, Execute, AnyExecutor, Row};\nfn z_query() { sqlx::Executor::execute; }' "crates/o3k-kernel/src"
echo "Test 12h: SQLx prelude wildcard -> FAIL"
check_fixture "SQLx prelude wildcard" 1 "SQL ARCHITECTURE VIOLATION" \
    'use sqlx::prelude::*;' "crates/o3k-kernel/src"
echo "Test 12i: SQLx wildcard -> FAIL"
check_fixture "SQLx wildcard" 1 "SQL ARCHITECTURE VIOLATION" \
    'use sqlx::*;' "crates/o3k-kernel/src"
echo "Test 12j: nested QueryBuilder path and alias -> FAIL"
check_fixture "nested QueryBuilder path and alias" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use sqlx::query_builder::QueryBuilder as Builder;\nfn z_query() { let _ = sqlx::query_builder::QueryBuilder::new("DELETE FROM t"); let _ = Builder::new("SELECT 1"); }' "crates/o3k-kernel/src"

echo "Test 13: SQL path-prefix collision -> FAIL"
check_fixture "SQL path-prefix collision" 1 "SQL ARCHITECTURE VIOLATION" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src" "postgres-extra.rs"

echo "Test 13a: SQL import after another statement on the same line -> FAIL"
check_fixture "SQL import after another statement" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use std::fmt; use sqlx::query;\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 13b: SQL import with a leading :: path -> FAIL"
check_fixture "SQL import with leading ::" 1 "SQL ARCHITECTURE VIOLATION" \
    $'use ::sqlx::query;\nfn z_query() { query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 13c: SQL import inside a block -> FAIL"
check_fixture "SQL import inside a block" 1 "SQL ARCHITECTURE VIOLATION" \
    $'fn z_query() { use sqlx::query; query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 13d: SQL import text inside a comment -> ACCEPT"
check_fixture "SQL import text inside a comment" 0 "" \
    $'// call order; use sqlx::query; is forbidden here\npub fn z_ok() {}' "crates/o3k-kernel/src"
echo "Test 13e: raw SQL after a pub use on the same line -> FAIL"
check_fixture "raw SQL after pub use on one line" 1 "SQL ARCHITECTURE VIOLATION" \
    $'pub use std::fmt; fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 14: forbidden architecture paths are not approved -> PASS"
python3 - "$GUARD" <<'PY'
import runpy
import sys

policy = runpy.run_path(sys.argv[1])
path_is_or_below = policy["_path_is_or_below"]
sql_paths = policy["APPROVED_SQL_PATHS"]
host_paths = policy["APPROVED_HOST_EXECUTION_PATHS"]

for path in (
    "bins/o3kd/src/main.rs",
    "bins/o3kd/src/composition/mod.rs",
    "bins/o3kd/src/composition/compute.rs",
    "crates/o3k-store/src/domain/records.rs",
    "crates/o3k-store/src/port/durable.rs",
    "crates/o3k-store/src/unified/mod.rs",
):
    assert not any(path_is_or_below(path, allowed) for allowed in sql_paths), path

for path in (
    "bins/o3kd/src/main.rs",
    "bins/o3kd/src/composition/mod.rs",
    "bins/o3kd/src/composition/compute.rs",
    "bins/o3k-compute/src/main.rs",
    "bins/o3k-compute/src/runtime.rs",
    "crates/o3k-network/src/gateway.rs",
    "crates/o3k-network/src/public.rs",
    "crates/o3k-network/src/canonical_policy.rs",
):
    assert not any(path_is_or_below(path, allowed) for allowed in host_paths), path

assert not any(path_is_or_below("crates/o3k-image/src/lib.rs", allowed) for allowed in host_paths)
assert any(path_is_or_below("crates/o3k-image/src/execution.rs", allowed) for allowed in host_paths)
print("  PASS: forbidden architecture paths remain unapproved")
PY

echo "Test 14a: SQL line prefilter only accepts patterns with a literal prefix -> PASS"
python3 - "$GUARD" <<'PY'
import runpy
import sys

policy = runpy.run_path(sys.argv[1])
requires = policy["requires_literal_prefix"]
for pattern in policy["SQL_PATTERNS"]:
    assert requires(pattern, "sqlx::"), pattern
assert requires(r"sqlx::(?:query|raw_sql)\b", "sqlx::")
for pattern in (
    r"sqlx::query\b|PgPool::connect",
    r"sqlx::?query",
    r"(?:sqlx::query)",
    r"query\b",
):
    assert not requires(pattern, "sqlx::"), pattern
print("  PASS: literal-prefix check rejects alternation and quantified prefixes")
PY
echo "Test 15: multiline std grouped Command import -> FAIL"
check_fixture "multiline std grouped Command import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::{\n    Command as HostCommand,\n    Stdio,\n};\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 16: multiline tokio grouped Command import -> FAIL"
check_fixture "multiline tokio grouped Command import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use tokio::process::{\n    Command as HostCommand,\n    Stdio,\n};\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 17: imported bare Command::new -> FAIL"
check_fixture "bare Command::new" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::Command;\npub fn z_run() { let _x = Command::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 18: std Command alias import -> FAIL"
check_fixture "std Command alias import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::Command as HostCommand;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 18a: Command import after blank lines reports the use line -> FAIL"
check_fixture "Command import line number" 1 "HOST EXECUTION ARCHITECTURE VIOLATION: crates/o3k-kernel/src/z_guard_test_fixture.rs:3" \
    $'\n\nuse std::process::Command as HostCommand;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 19: std grouped Command alias import -> FAIL"
check_fixture "std grouped Command alias import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::{Command as HostCommand, Stdio};\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 20: std Command type alias -> FAIL"
check_fixture "std Command type alias" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'type HostCommand = std::process::Command; pub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 21: tokio Command alias import -> FAIL"
check_fixture "tokio Command alias import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use tokio::process::Command as HostCommand;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 22: tokio grouped Command alias import -> FAIL"
check_fixture "tokio grouped Command alias import" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use tokio::process::{Command as HostCommand, Stdio};\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 23: fully qualified Command::new -> FAIL"
check_fixture "fully qualified Command::new" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _x = std::process::Command::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 24: tokio qualified Command::new -> FAIL"
check_fixture "tokio qualified Command::new" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _x = tokio::process::Command::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 24a: aliased Command import after another statement -> FAIL"
check_fixture "aliased Command import after another statement" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::fmt; use std::process::Command as HostCommand;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 24b: aliased Command import with a leading :: path -> FAIL"
check_fixture "aliased Command import with leading ::" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use ::std::process::Command as HostCommand;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 24c: public Command type alias with a leading :: path -> FAIL"
check_fixture "public Command type alias" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'pub type HostCommand = ::std::process::Command;\npub fn z_run() { let _x = HostCommand::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 24d: Command import text inside a comment -> ACCEPT"
check_fixture "Command import text inside a comment" 0 "" \
    $'// e.g. { use std::process::Command; }\npub fn z_ok() {}' "crates/o3k-kernel/src"
echo "Test 25: Command::new after #[cfg(test)] -> FAIL"
check_fixture "Command after cfg(test)" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'#[cfg(test)] mod tests {}\nfn production_after_tests() { let _ = Command::new("ls"); }' "crates/o3k-kernel/src"
echo "Test 26: SQL after #[cfg(test)] -> FAIL"
check_fixture "SQL after cfg(test)" 1 "SQL ARCHITECTURE VIOLATION" \
    $'#[cfg(test)] mod tests {}\nfn production_after_tests() { sqlx::query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 26n: SQL after cfg(test) module containing an 'n' char literal -> FAIL"
check_fixture "SQL after cfg(test) with 'n' char literal" 1 "SQL ARCHITECTURE VIOLATION: crates/o3k-kernel/src/z_guard_test_fixture.rs:5" \
    $'#[cfg(test)]\nmod tests {\n    fn chars() -> [char; 2] { [\'n\',\'{\'] }\n}\nfn production_after_tests() { sqlx::query("SELECT 1"); }' "crates/o3k-kernel/src"
echo "Test 26a: SQL inside cfg(test) module -> ACCEPT"
check_fixture "SQL inside cfg(test) module" 0 "" \
    $'#[cfg(test)]\nmod tests {\n    fn test_query() { sqlx::query("SELECT 1"); }\n}' "crates/o3k-kernel/src"
echo "Test 26b: Command inside cfg(test) module -> ACCEPT"
check_fixture "Command inside cfg(test) module" 0 "" \
    $'#[cfg(test)]\nmod tests {\n    use std::process::Command;\n    fn test_command() { let _ = Command::new("sleep"); }\n}' "crates/o3k-kernel/src"

echo "Test 27: raw Linux wrapper in canonical Network -> FAIL"
check_fixture "raw Linux wrapper in canonical Network" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { run("ip", &["link"]); }' "crates/o3k-network/src"
echo "Test 28: host command in o3kd composition -> FAIL"
check_fixture "host command in o3kd composition" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _ = Command::new("ip"); }' "bins/o3kd/src/composition"
echo "Test 29: host command in Compute binary source -> FAIL"
check_fixture "host command in Compute binary source" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _ = Command::new("ip"); }' "bins/o3k-compute/src"
echo "Test 30: shell execution -> FAIL"
check_fixture "shell execution" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _ = Command::new("sh").arg("-c").arg("true"); }' "crates/o3k-kernel/src"

echo "Test 31: approved SQLite persistence -> ACCEPT"
check_fixture "approved SQLite persistence" 0 "" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src/sqlite"
echo "Test 32: approved PostgreSQL persistence -> ACCEPT"
check_fixture "approved PostgreSQL persistence" 0 "" \
    'pub fn z_query() { sqlx::query("SELECT 1"); }' "crates/o3k-store/src/postgres"
echo "Test 32a: approved PostgreSQL execution capabilities -> ACCEPT"
check_fixture "approved PostgreSQL execution capabilities" 0 "" \
    $'use sqlx::Executor;\nfn z_query() { let _ = sqlx::query_builder::QueryBuilder::new("SELECT 1"); }' "crates/o3k-store/src/postgres"
echo "Test 33: approved Linux Network execution through bounded helper -> ACCEPT"
check_fixture "approved Linux Network execution" 0 "" \
    $'use o3k_host_command::run;\npub fn z_run() { let mut command = std::process::Command::new("ip"); let _ = run(&mut command, o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33a: shell alias remains forbidden in approved execution -> FAIL"
check_fixture "shell alias in approved execution" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\nuse std::process::Command as HostCommand;\npub fn z_run() { let mut command = HostCommand::new("sh").arg("-c"); let _ = run(&mut command, o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33b: direct process output in approved adapter -> FAIL"
check_fixture "direct process output in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run() { let _ = std::process::Command::new("ip").arg("link").output(); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33c: direct process spawn in approved adapter -> FAIL"
check_fixture "direct process spawn in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run() { let _ = std::process::Command::new("ip").arg("link").spawn(); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33d: approved adapter Command without bounded helper -> FAIL"
check_fixture "approved adapter Command without bounded helper" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    'pub fn z_run() { let _ = std::process::Command::new("ip"); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33e: long-lived marker in a different dnsmasq file -> FAIL"
check_fixture "long-lived marker in different dnsmasq file" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'pub fn z_launch() {\n    // o3k-host-command: long-lived process exception. Supervisor owns child lifecycle.\n    let mut child = std::process::Command::new("dnsmasq");\n    let _ = child.spawn();\n    let _ = child.wait();\n}' "crates/o3k-dhcp/src"
echo "Test 33f: long-lived marker outside exception path -> FAIL"
check_fixture "long-lived marker outside exception path" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_launch() {\n    // o3k-host-command: long-lived process exception.\n    let mut child = std::process::Command::new("dnsmasq");\n    let _ = child.spawn();\n}' "crates/o3k-network/src/linux_fabric"
echo "Test 33g: long-lived marker missing in exception path -> FAIL"
check_fixture "long-lived marker missing in exception path" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'pub fn z_launch() { let mut child = std::process::Command::new("dnsmasq"); let _ = child.spawn(); }' "crates/o3k-dhcp/src"
echo "Test 33h: long-lived exception file/function/marker semantics -> PASS"
python3 - "$GUARD" <<'PY'
import runpy
import sys

policy = runpy.run_path(sys.argv[1])
allowed = policy["_long_lived_exception_allowed"]
spans = policy["_rust_function_spans"]
lifecycle = policy["_direct_process_lifecycle_matches"]
enclosing = policy["_enclosing_function"]


def exception_applies(code, rel="crates/o3k-dhcp/src/lib.rs"):
    lines = tuple(code.splitlines())
    functions = spans(code)
    matches = lifecycle(code)
    assert matches, code
    match = matches[0]
    function = enclosing(functions, match.start())
    line_number = code.count("\n", 0, match.start()) + 1
    return allowed(rel, function, line_number, lines)


marker = "// o3k-host-command: long-lived process exception"
allowed_code = (
    "fn stop(&mut self) {\n"
    f"    {marker}\n"
    "    let _ = child.try_wait();\n"
    "}\n"
)
assert exception_applies(allowed_code)

missing_marker = "fn stop(&mut self) {\n    let _ = child.try_wait();\n}\n"
assert not exception_applies(missing_marker)

wrong_function = (
    "fn other(&mut self) {\n"
    f"    {marker}\n"
    "    let _ = child.try_wait();\n"
    "}\n"
)
assert not exception_applies(wrong_function)

wrong_file = allowed_code
assert not exception_applies(wrong_file, "crates/o3k-dhcp/src/other.rs")

too_far = (
    "fn stop(&mut self) {\n"
    f"    {marker}\n"
    + "".join("    \n" for _ in range(25))
    + "    let _ = child.try_wait();\n"
    "}\n"
)
assert not exception_applies(too_far)

string_marker_code = (
    "fn stop(&mut self) {\n"
    '    let _ = "// o3k-host-command: long-lived process exception";\n'
    '    let _ = r#"// o3k-host-command: long-lived process exception"#;\n'
    "    let _ = child.try_wait();\n"
    "}\n"
)
assert not exception_applies(string_marker_code)

comment_code = (
    "fn stop(&mut self) {\n"
    f"    {marker}\n"
    "    let _ = child.try_wait();\n"
    "    let _ = child.kill();\n"
    "}\n"
)
comment_lines = tuple(comment_code.splitlines())
comment_functions = spans(comment_code)
matches = lifecycle(comment_code)
assert len(matches) == 2
first, second = sorted(matches, key=lambda match: match.start())
used = set()
first_line = comment_code.count("\n", 0, first.start()) + 1
second_line = comment_code.count("\n", 0, second.start()) + 1
assert allowed(
    "crates/o3k-dhcp/src/lib.rs",
    enclosing(comment_functions, first.start()),
    first_line,
    comment_lines,
    used,
)
assert not allowed(
    "crates/o3k-dhcp/src/lib.rs",
    enclosing(comment_functions, second.start()),
    second_line,
    comment_lines,
    used,
)

two_marker_code = (
    "fn stop(&mut self) {\n"
    f"    {marker}\n"
    "    let _ = child.try_wait();\n"
    f"    {marker}\n"
    "    let _ = child.kill();\n"
    "}\n"
)
two_marker_lines = tuple(two_marker_code.splitlines())
two_marker_functions = spans(two_marker_code)
two_matches = sorted(lifecycle(two_marker_code), key=lambda match: match.start())
assert len(two_matches) == 2
used_two = set()
for match in two_matches:
    line_number = two_marker_code.count("\n", 0, match.start()) + 1
    assert allowed(
        "crates/o3k-dhcp/src/lib.rs",
        enclosing(two_marker_functions, match.start()),
        line_number,
        two_marker_lines,
        used_two,
    )
print("  PASS: long-lived exception requires real per-event attached comment markers")
PY
echo "Test 33i: direct process try_wait in approved adapter -> FAIL"
check_fixture "direct process try_wait in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run(c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); let _ = c.try_wait(); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33j: direct process kill in approved adapter -> FAIL"
check_fixture "direct process kill in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run(c: &mut std::process::Child) { let _ = run(&mut std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); let _ = c.kill(); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33k: direct process exec with argv in approved adapter -> FAIL"
check_fixture "direct process exec with argv in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\nuse std::os::unix::process::CommandExt;\npub fn z_run(c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); let _ = c.exec(&["ip", "link"]); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33k1: direct process exec with single argument -> FAIL"
check_fixture "direct process exec with single argument" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::os::unix::process::CommandExt;\npub fn z_run(c: &mut std::process::Command, program: std::ffi::CString) { let _ = c.exec(program); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33k2: unrelated execution/execute methods -> ACCEPT"
check_fixture "unrelated execution and execute methods" 0 "" \
    $'struct Helper;\nimpl Helper { fn execution(&self) {} fn execute(&self) {} }\npub fn z_run(helper: &Helper) { helper.execution(); helper.execute(); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33l: UFCS Child::wait in approved adapter -> FAIL"
check_fixture "UFCS Child::wait in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run(child: &mut std::process::Child) { let _ = std::process::Child::wait(child); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33m: UFCS Command::spawn in approved adapter -> FAIL"
check_fixture "UFCS Command::spawn in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use o3k_host_command::run;\npub fn z_run(c: &mut std::process::Command) { let _ = std::process::Command::spawn(c); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33n: UFCS CommandExt::exec in approved adapter -> FAIL"
check_fixture "UFCS CommandExt::exec in approved adapter" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::os::unix::process::CommandExt;\npub fn z_run(c: &mut std::process::Command) { let _ = CommandExt::exec(c, &["ip"]); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33o: helper reference in one function does not exempt another construction -> FAIL"
check_fixture "helper reference does not exempt another construction" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_bounded(c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); }\npub fn z_unbounded() { let _ = std::process::Command::new("ip"); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33p: Command-returning builder function -> ACCEPT"
check_fixture "Command-returning builder function" 0 "" \
    'pub fn z_build() -> std::process::Command { std::process::Command::new("ip") }' "crates/o3k-network/src/linux_fabric"
echo "Test 33q: bounded wrapper chain -> ACCEPT"
check_fixture "bounded wrapper chain" 0 "" \
    $'use o3k_host_command::run;\nfn z_inner(c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); }\npub fn z_outer() { let mut c = std::process::Command::new("ip"); z_inner(&mut c); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33r: aliased Child UFCS lifecycle call -> FAIL"
check_fixture "aliased Child UFCS lifecycle call" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::Child as C;\npub fn z_run(c: &mut C) { let _ = C::wait(c); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33s: aliased CommandExt UFCS exec -> FAIL"
check_fixture "aliased CommandExt UFCS exec" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::os::unix::process::CommandExt as CE;\npub fn z_run(c: &mut std::process::Command) { let _ = CE::exec(c, &["ip"]); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33t: grouped and type-alias lifecycle forms -> FAIL"
check_fixture "grouped and type-alias lifecycle forms" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process::{Child as C};\ntype ChildAlias = std::process::Child;\npub fn z_run(c: &mut C, d: &mut ChildAlias) { let _ = C::wait(c); let _ = ChildAlias::kill(d); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33u: aliased Command construction routed through helper -> ACCEPT"
check_fixture "aliased Command construction routed through helper" 0 "" \
    $'use std::process::Command as C;\nuse o3k_host_command::run;\npub fn z_run() { let mut c = C::new("ip"); let _ = run(&mut c, o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33v: mixed helper call and unrelated raw Command -> FAIL"
check_fixture "mixed helper call and unrelated raw Command" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_mixed(c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); let _ = std::process::Command::new("ip"); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33w: mixed helper call and unflowed raw binding -> FAIL"
check_fixture "mixed helper call and unflowed raw binding" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_mixed(c: &mut std::process::Command) { let raw = std::process::Command::new("ip"); let _ = run(c, o3k_host_command::CommandLimits::default()); let _ = raw; }' "crates/o3k-network/src/linux_fabric"
echo "Test 33x: same-named trait default raw construction not hidden by impl helper -> FAIL"
check_fixture "same-named trait default raw construction" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\ntrait T { fn run(&self, c: &mut std::process::Command) { let _ = std::process::Command::new("ip"); } }\nstruct X;\nimpl T for X { fn run(&self, c: &mut std::process::Command) { let _ = run(c, o3k_host_command::CommandLimits::default()); } }' "crates/o3k-network/src/linux_fabric"
echo "Test 33y: module-qualified type alias Child -> FAIL"
check_fixture "module-qualified type alias Child" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process;\ntype C = process::Child;\ntype D = C;\npub fn z_run(c: &mut C, d: &mut D) { let _ = C::wait(c); let _ = D::kill(d); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33z: renamed module-qualified type alias Child -> FAIL"
check_fixture "renamed module-qualified type alias Child" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::process as p;\ntype C = p::Child;\npub fn z_run(c: &mut C) { let _ = C::wait(c); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33aa: chained Command type aliases order-independent -> FAIL"
check_fixture "chained Command type aliases order-independent" 1 "Command constructed without bounded host-command helper" \
    $'type B = A;\ntype A = std::process::Command;\ntype D = B;\npub fn z_run() { let _ = D::new("ip"); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ab: nested module import and CommandExt type alias chain -> FAIL"
check_fixture "nested module import and CommandExt type alias chain" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'use std::{os::unix::process as p};\ntype CE = p::CommandExt;\ntype Leaf = CE;\npub fn z_run(c: &mut std::process::Command) { let _ = Leaf::exec(c, &["ip"]); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ac: chained module-qualified Command type aliases -> FAIL"
check_fixture "chained module-qualified Command type aliases" 1 "Command constructed without bounded host-command helper" \
    $'use std::process as p;\ntype A = p::Command;\ntype B = A;\npub fn z_run() { let _ = B::new("ip"); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ad: raw Command binding passed only through same-named field -> FAIL"
check_fixture "raw Command binding passed only through same-named field" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\nstruct Holder { c: std::process::Command }\npub fn z_run(holder: &mut Holder) { let c = std::process::Command::new("evil"); let _ = run(&mut holder.c, o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ae: helper call inside uninvoked closure -> FAIL"
check_fixture "helper call inside uninvoked closure" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_run() { let _deferred = move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33af: uninvoked closure sink does not route outer Command binding -> FAIL"
check_fixture "uninvoked closure sink does not route outer Command binding" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_run() { let mut command = std::process::Command::new("ip"); let _deferred = move || run(&mut command, o3k_host_command::CommandLimits::default()); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ag: closure passed to unknown helper is not treated as invoked -> FAIL"
check_fixture "closure passed to unknown helper is not treated as invoked" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\nfn defer<F: FnOnce()>(_: F) {}\npub fn z_run() { defer(|| { let _ = run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); }); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ah: helper call inside if false dead branch -> FAIL"
check_fixture "helper call inside if false dead branch" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_run() { if false { let _ = run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); } }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ai: helper call inside dead else branch -> FAIL"
check_fixture "helper call inside dead else branch" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_run() { if true { } else { let _ = run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); } }' "crates/o3k-network/src/linux_fabric"
echo "Test 33aj: helper call inside while false dead branch -> FAIL"
check_fixture "helper call inside while false dead branch" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\npub fn z_run() { while false { let _ = run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); } }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ak: direct, as_mut, shared-ref, and cancellable bounded flows -> ACCEPT"
check_fixture "direct, as_mut, shared-ref, and cancellable bounded flows" 0 "" \
    $'use o3k_host_command::run;\npub fn z_direct() { let _ = run(&mut std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()); }\npub fn z_as_mut() { let mut command = std::process::Command::new("ip"); let _ = run(command.as_mut(), o3k_host_command::CommandLimits::default()); }\npub fn z_shared() { let command = std::process::Command::new("ip"); let _ = run(&command, o3k_host_command::CommandLimits::default()); }\npub fn z_cancellable(cancel: &std::sync::atomic::AtomicBool) { let _ = o3k_host_command::run_cancellable(&mut std::process::Command::new("ip"), o3k_host_command::CommandLimits::default(), cancel); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33al: invoked spawn and immediate closures remain bounded -> ACCEPT"
check_fixture "invoked spawn and immediate closures remain bounded" 0 "" \
    $'use o3k_host_command::run;\npub fn z_spawn_blocking() { let _ = tokio::task::spawn_blocking(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }\npub fn z_thread_spawn() { let _ = std::thread::spawn(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }\npub fn z_immediate() { let _ = (move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default()))(); }' "crates/o3k-network/src/linux_fabric"

echo "Test 33am: duplicate alias names across modules for Child -> FAIL"
check_fixture "duplicate alias names across modules for Child" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'mod a { use std::process::Child as C; pub fn f(c: &mut C) { let _ = C::wait(c); } }\nmod b { use std::fs::File as C; }' "crates/o3k-network/src/linux_fabric"
echo "Test 33an: duplicate alias names across modules for Command -> FAIL"
check_fixture "duplicate alias names across modules for Command" 1 "Command constructed without bounded host-command helper" \
    $'mod a { use std::process::Command as C; pub fn f() { let _ = C::new("ip"); } }\nmod b { use std::fs::File as C; }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ao: duplicate alias names across modules for CommandExt -> FAIL"
check_fixture "duplicate alias names across modules for CommandExt" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'mod a { use std::os::unix::process::CommandExt as C; pub fn f(c: &mut std::process::Command) { let _ = C::exec(c, &["ip"]); } }\nmod b { use std::fs::File as C; }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ap: later type alias does not overwrite earlier Child alias -> FAIL"
check_fixture "later type alias does not overwrite earlier Child alias" 1 "HOST EXECUTION ARCHITECTURE VIOLATION" \
    $'mod a { use std::process::Child as C; pub fn f(c: &mut C) { let _ = C::wait(c); } }\nmod b { pub type C = std::fs::File; }' "crates/o3k-network/src/linux_fabric"
echo "Test 33aq: fake spawn_blocking path does not invoke closure -> FAIL"
check_fixture "fake spawn_blocking path does not invoke closure" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\nmod fake { pub fn spawn_blocking<F: FnOnce()>(_f: F) {} }\npub fn z_run() { fake::spawn_blocking(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33ar: fake thread::spawn path does not invoke closure -> FAIL"
check_fixture "fake thread::spawn path does not invoke closure" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\nmod fake { pub mod thread { pub fn spawn<F: FnOnce()>(_f: F) {} } }\npub fn z_run() { fake::thread::spawn(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33as: fake tokio task spawn_blocking path does not invoke closure -> FAIL"
check_fixture "fake tokio task spawn_blocking path does not invoke closure" 1 "Command constructed without bounded host-command helper" \
    $'use o3k_host_command::run;\nmod fake { pub mod tokio { pub mod task { pub fn spawn_blocking<F: FnOnce()>(_f: F) {} } } }\npub fn z_run() { fake::tokio::task::spawn_blocking(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }' "crates/o3k-network/src/linux_fabric"
echo "Test 33at: documented spawn forms remain bounded -> ACCEPT"
check_fixture "documented spawn forms remain bounded" 0 "" \
    $'use o3k_host_command::run;\npub fn z_bare_spawn_blocking() { spawn_blocking(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }\npub fn z_thread_spawn() { thread::spawn(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }\npub fn z_tokio_spawn() { tokio::spawn(move || run(std::process::Command::new("ip"), o3k_host_command::CommandLimits::default())); }' "crates/o3k-network/src/linux_fabric"

echo "Test 34: test-only file -> ACCEPT"
TEST_FIXTURE_DIR="$REPO_ROOT/tests/z_guard_fixtures"
mkdir -p "$TEST_FIXTURE_DIR"
TEST_FIXTURE="$TEST_FIXTURE_DIR/test_guard_ok.rs"
CLEANUP_FILES+=("$TEST_FIXTURE")
printf '%s\n' 'pub fn z_query() { sqlx::query("SELECT 1"); }' > "$TEST_FIXTURE"
rc=0
output=$(python3 "$GUARD" 2>&1) || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "  PASS: test-only file ignored"
    PASS=$((PASS + 1))
else
    echo "  FAIL: test-only file caused violation"
    echo "    guard output: $(echo "$output" | tail -5)"
    FAIL=$((FAIL + 1))
    ERRORS+="  - test-only file: unexpected violation\n"
fi
rm -f -- "$TEST_FIXTURE"
rmdir "$TEST_FIXTURE_DIR" 2>/dev/null || true

echo "Test 34a: new oversized production module -> FAIL"
OVERSIZED_FIXTURE="$(python3 - <<'PY'
print("\n".join(f"pub fn z_line_{i:04d}() {{}}" for i in range(1501)))
PY
)"
check_fixture "new oversized production module" 1 "MODULE SIZE BUDGET VIOLATION" \
    "$OVERSIZED_FIXTURE" "crates/o3k-kernel/src" "z_guard_oversized_fixture.rs"

echo "Test 34b: oversized test-only file -> ACCEPT"
TEST_FIXTURE_DIR="$REPO_ROOT/tests/z_guard_fixtures"
mkdir -p "$TEST_FIXTURE_DIR"
MODULE_TEST_FIXTURE="$TEST_FIXTURE_DIR/oversized_production_noise.rs"
CLEANUP_FILES+=("$MODULE_TEST_FIXTURE")
printf '%s\n' "$OVERSIZED_FIXTURE" > "$MODULE_TEST_FIXTURE"
rc=0
output=$(python3 "$GUARD" 2>&1) || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "  PASS: oversized test-only file ignored"
    PASS=$((PASS + 1))
else
    echo "  FAIL: oversized test-only file caused violation"
    echo "    guard output: $(echo "$output" | tail -5)"
    FAIL=$((FAIL + 1))
    ERRORS+="  - oversized test-only file: unexpected violation\n"
fi
rm -f -- "$MODULE_TEST_FIXTURE"
rmdir "$TEST_FIXTURE_DIR" 2>/dev/null || true

echo "Test 34c: module baseline loader validation and ratchet semantics -> PASS"
python3 - "$GUARD" "$REPO_ROOT" <<'PY'
import json
import runpy
import sys
import tempfile
from pathlib import Path
from unittest import mock

policy = runpy.run_path(sys.argv[1])
root = Path(sys.argv[2]).resolve()
assert policy["REPO_ROOT"] == root
budget = policy["MODULE_PRODUCTION_LINE_BUDGET"]
metric = policy["MODULE_LINE_BASELINE_METRIC"]
ceilings = policy["MODULE_LINE_BASELINE_CEILINGS"]


def baseline_doc(**overrides):
    data = {
        "schema_version": policy["MODULE_LINE_BASELINE_SCHEMA_VERSION"],
        "budget": budget,
        "metric": metric,
        "files": {},
    }
    data.update(overrides)
    return data


def write_json(directory: Path, name: str, value) -> Path:
    path = directory / name
    if isinstance(value, bytes):
        path.write_bytes(value)
    elif isinstance(value, str):
        path.write_text(value, encoding="utf-8")
    else:
        path.write_text(json.dumps(value), encoding="utf-8")
    return path


def check_error(errors, needle):
    assert errors, f"expected error containing {needle!r}, got none"
    assert any(needle in error for error in errors), (needle, errors)


with tempfile.TemporaryDirectory() as temporary:
    temp = Path(temporary)

    check_error(
        policy["check_module_production_lines"]([], temp / "missing.json"),
        "missing",
    )

    check_error(
        policy["check_module_production_lines"](
            [], write_json(temp, "malformed.json", "{not-json")
        ),
        "cannot read",
    )
    check_error(
        policy["check_module_production_lines"](
            [], write_json(temp, "bad-utf8.json", b"\xff\xfe")
        ),
        "cannot read",
    )
    readable = write_json(temp, "readable.json", baseline_doc())
    with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")):
        check_error(
            policy["check_module_production_lines"]([], readable),
            "cannot read",
        )

    for index, raw in enumerate(("[]", "null", json.dumps("baseline"), "true")):
        check_error(
            policy["check_module_production_lines"](
                [], write_json(temp, f"non-dict-{index}.json", raw)
            ),
            "must be a JSON object",
        )
    duplicate_keys = (
        '{"schema_version":1,"schema_version":1,"budget":1500,"metric":'
        + json.dumps(metric)
        + ',"files":{}}'
    )
    check_error(
        policy["check_module_production_lines"](
            [], write_json(temp, "duplicate-keys.json", duplicate_keys)
        ),
        "duplicate JSON key",
    )

    for field in ("schema_version", "budget", "metric", "files"):
        data = baseline_doc()
        data.pop(field)
        check_error(
            policy["check_module_production_lines"](
                [], write_json(temp, f"missing-{field}.json", data)
            ),
            "missing baseline field",
        )
    data = baseline_doc()
    data["unknown_field"] = True
    check_error(
        policy["check_module_production_lines"](
            [], write_json(temp, "unknown-field.json", data)
        ),
        "unknown baseline field",
    )

    for value in (0, 2, True, "1"):
        check_error(
            policy["check_module_production_lines"](
                [],
                write_json(
                    temp,
                    f"schema-{value!r}.json",
                    baseline_doc(schema_version=value),
                ),
            ),
            "unsupported schema_version",
        )
    for value in (1499, 1501, True, "1500"):
        check_error(
            policy["check_module_production_lines"](
                [],
                write_json(temp, f"budget-{value!r}.json", baseline_doc(budget=value)),
            ),
            "does not match enforced budget",
        )
    check_error(
        policy["check_module_production_lines"](
            [],
            write_json(temp, "wrong-metric.json", baseline_doc(metric="wrong")),
        ),
        "does not match enforced metric",
    )

    for value in ([], "files", None, True):
        check_error(
            policy["check_module_production_lines"](
                [],
                write_json(temp, f"files-{value!r}.json", baseline_doc(files=value)),
            ),
            "files must be an object",
        )

    approved = next(iter(ceilings))
    for value in ("1601", True, 1500, 1499, 1600.0, None):
        check_error(
            policy["check_module_production_lines"](
                [],
                write_json(
                    temp,
                    f"count-{value!r}.json",
                    baseline_doc(files={approved: value}),
                ),
            ),
            "invalid over-budget count",
        )

    bad_paths = [
        "/tmp/absolute.rs",
        "../escape.rs",
        "crates\\backslash.rs",
        "./crates/leading.rs",
        "crates//double.rs",
        "crates/./dot.rs",
        "crates/not-rust.txt",
        "crates/foo.rs/",
        "crates/../escape.rs",
        "",
    ]
    for index, bad_path in enumerate(bad_paths):
        check_error(
            policy["check_module_production_lines"](
                [],
                write_json(
                    temp,
                    f"bad-path-{index}.json",
                    baseline_doc(files={bad_path: 1600}),
                ),
            ),
            "invalid path entry",
        )

    check_error(
        policy["check_module_production_lines"](
            [],
            write_json(
                temp,
                "added-path.json",
                baseline_doc(files={"crates/o3k-kernel/src/not-approved.rs": 1600}),
            ),
        ),
        "not an approved frozen-baseline path",
    )
    check_error(
        policy["check_module_production_lines"](
            [],
            write_json(
                temp,
                "raised-count.json",
                baseline_doc(files={approved: ceilings[approved] + 1}),
            ),
        ),
        "exceeds frozen ceiling",
    )

    entries, error = policy["_load_module_line_baseline"]()
    assert error is None, error
    assert set(entries) <= set(ceilings)
    for rel, count in entries.items():
        assert budget < count <= ceilings[rel]

    probe = root / "crates/o3k-kernel/src/z_guard_budget_probe.rs"
    probe_rel = str(probe.relative_to(root))

    def write_probe(count: int) -> None:
        probe.write_text(
            "\n".join(f"pub fn z_line_{i}() {{}}" for i in range(count)) + "\n",
            encoding="utf-8",
        )
        policy["_production_source"].cache_clear()

    try:
        write_probe(1600)
        check_error(
            policy["check_module_production_lines"]([probe]),
            "MODULE SIZE BUDGET VIOLATION",
        )
        check_error(
            policy["check_module_production_lines"](
                [probe],
                write_json(
                    temp,
                    "add-probe.json",
                    baseline_doc(files={probe_rel: 1600}),
                ),
            ),
            "not an approved frozen-baseline path",
        )

        function_globals = policy["check_module_production_lines"].__globals__
        original_ceilings = function_globals["MODULE_LINE_BASELINE_CEILINGS"]
        function_globals["MODULE_LINE_BASELINE_CEILINGS"] = {
            **ceilings,
            probe_rel: 1650,
        }
        try:
            approved_probe = write_json(
                temp,
                "approved-probe.json",
                baseline_doc(files={probe_rel: 1600}),
            )
            assert policy["check_module_production_lines"]([probe], approved_probe) == []

            write_probe(1601)
            check_error(
                policy["check_module_production_lines"]([probe], approved_probe),
                "MODULE SIZE BUDGET REGRESSION",
            )
            check_error(
                policy["check_module_production_lines"](
                    [probe],
                    write_json(
                        temp,
                        "raise-probe.json",
                        baseline_doc(files={probe_rel: 1651}),
                    ),
                ),
                "exceeds frozen ceiling",
            )

            write_probe(1550)
            ratcheted = write_json(
                temp,
                "ratcheted.json",
                baseline_doc(files={probe_rel: 1550}),
            )
            assert policy["check_module_production_lines"]([probe], ratcheted) == []
            stale = write_json(
                temp,
                "stale.json",
                baseline_doc(files={probe_rel: 1600}),
            )
            check_error(
                policy["check_module_production_lines"]([probe], stale),
                "MODULE SIZE BASELINE STALE",
            )

            write_probe(1500)
            check_error(
                policy["check_module_production_lines"]([probe], ratcheted),
                "within budget",
            )
            check_error(
                policy["check_module_production_lines"]([probe], stale),
                "within budget",
            )
        finally:
            function_globals["MODULE_LINE_BASELINE_CEILINGS"] = original_ceilings
    finally:
        probe.unlink(missing_ok=True)
print("  PASS: baseline loader rejects invalid input, adds, raises, and stale counts")
PY
PASS=$((PASS + 1))

echo "Test 34d: full guard baseline add/raise/ratchet-down behavior -> PASS"
python3 - "$GUARD" "$REPO_ROOT" <<'PY'
import contextlib
import copy
import io
import json
import runpy
import sys
import tempfile
from pathlib import Path

policy = runpy.run_path(sys.argv[1])
root = Path(sys.argv[2]).resolve()
main_globals = policy["main"].__globals__
assert main_globals["REPO_ROOT"] == root
original_baseline = main_globals["MODULE_LINE_BASELINE"]
original_ceilings = main_globals["MODULE_LINE_BASELINE_CEILINGS"]
real_document = json.loads(original_baseline.read_text(encoding="utf-8"))
probe = root / "crates/o3k-kernel/src/z_guard_full_baseline_probe.rs"
probe_rel = str(probe.relative_to(root))


def write_probe(count: int) -> None:
    probe.write_text(
        "\n".join(f"pub fn z_full_line_{i}() {{}}" for i in range(count)) + "\n",
        encoding="utf-8",
    )
    policy["_production_source"].cache_clear()


def run_main(baseline_path: Path, ceilings: dict[str, int]) -> tuple[int, str]:
    main_globals["MODULE_LINE_BASELINE"] = baseline_path
    main_globals["MODULE_LINE_BASELINE_CEILINGS"] = ceilings
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        return policy["main"](), output.getvalue()


try:
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        write_probe(1600)

        added = copy.deepcopy(real_document)
        added["files"][probe_rel] = 1600
        added_path = temp / "added.json"
        added_path.write_text(json.dumps(added), encoding="utf-8")
        rc, output = run_main(added_path, original_ceilings)
        assert rc == 1, output
        assert "not an approved frozen-baseline path" in output, output

        raised = copy.deepcopy(real_document)
        existing = next(iter(original_ceilings))
        raised["files"][existing] = original_ceilings[existing] + 1
        raised_path = temp / "raised.json"
        raised_path.write_text(json.dumps(raised), encoding="utf-8")
        rc, output = run_main(raised_path, original_ceilings)
        assert rc == 1, output
        assert "exceeds frozen ceiling" in output, output

        write_probe(1550)
        ratcheted = copy.deepcopy(real_document)
        ratcheted["files"][probe_rel] = 1550
        ratcheted_path = temp / "ratcheted.json"
        ratcheted_path.write_text(json.dumps(ratcheted), encoding="utf-8")
        rc, output = run_main(ratcheted_path, {**original_ceilings, probe_rel: 1650})
        assert rc == 0, output
        assert "GUARDRAIL CHECK PASSED" in output, output
finally:
    probe.unlink(missing_ok=True)
    main_globals["MODULE_LINE_BASELINE"] = original_baseline
    main_globals["MODULE_LINE_BASELINE_CEILINGS"] = original_ceilings
print("  PASS: full guard rejects baseline path add/count raise and accepts valid ratchet-down")
PY
PASS=$((PASS + 1))

echo "Test 34e: shared production/test/example scope agreement -> PASS"
python3 - "$GUARD" "$REPO_ROOT" <<'PY'
import importlib.util
import runpy
import shutil
import sys
from pathlib import Path

guard = runpy.run_path(sys.argv[1])
root = Path(sys.argv[2]).resolve()
inventory_path = root / "scripts" / "maintainability-inventory.py"
spec = importlib.util.spec_from_file_location("maintainability_inventory_guard_test", inventory_path)
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)

created_files = []
created_dirs = []


def make_file(relative: str, content: str) -> Path:
    path = root / relative
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True)
        created_dirs.append(parent)
    path.write_text(content, encoding="utf-8")
    created_files.append(path)
    return path


def oversized(count: int = 1601) -> str:
    return "\n".join(f"pub fn z_scope_line_{i}() {{}}" for i in range(count)) + "\n"


def inventory_prod_count(path: Path) -> int:
    rel = str(path.relative_to(root))
    lines = path.read_text(encoding="utf-8").splitlines()
    test_lines = inventory.classify_rust_lines(
        lines, inventory.is_non_production_path(rel)
    )
    return sum(
        bool(line.strip()) and not line.strip().startswith("//")
        for line, is_test in zip(lines, test_lines)
        if not is_test
    )


def guard_count(path: Path) -> int:
    return guard["production_line_count"](path)


def assert_agree(path: Path, expected: int) -> None:
    guard_value = guard_count(path)
    inventory_value = inventory_prod_count(path)
    assert guard_value == expected, (path, guard_value, expected)
    assert inventory_value == expected, (path, inventory_value, expected)
    assert guard_value == inventory_value, (path, guard_value, inventory_value)


try:
    production = make_file("crates/o3k-kernel/src/z_guard_scope_production.rs", oversized())
    inline_cfg_tests = make_file(
        "crates/o3k-kernel/src/z_guard_scope_inline_cfg.rs",
        "pub fn z_scope_production_line() {}\n"
        "#[cfg(test)]\nmod tests {\n"
        + "\n".join(f"    fn test_line_{i}() {{}}" for i in range(1601))
        + "\n}\n",
    )
    foo_tests = make_file("crates/o3k-kernel/src/foo_tests.rs", oversized())
    tests_rs = make_file(
        "crates/o3k-kernel/src/z_guard_scope_tests/tests.rs", oversized()
    )
    example = make_file("examples/z_guard_scope_example.rs", oversized())
    conformance = make_file(
        "conformance/z_guard_scope_conformance.rs", oversized()
    )

    assert_agree(production, 1601)
    assert_agree(inline_cfg_tests, 1)
    assert_agree(foo_tests, 0)
    assert_agree(tests_rs, 0)
    assert_agree(example, 0)
    assert_agree(conformance, 0)

    non_production = (foo_tests, tests_rs, example, conformance)
    for path in non_production:
        assert guard["production_line_count"](path) == 0
        assert inventory.is_non_production_path(str(path.relative_to(root)))
    assert not inventory.is_non_production_path(
        str(inline_cfg_tests.relative_to(root))
    )

    all_files = guard["rust_source_files"]()
    without_production_fixture = [path for path in all_files if path != production]
    assert guard["check_module_production_lines"](without_production_fixture) == []
    errors = guard["check_module_production_lines"](all_files)
    assert any("MODULE SIZE BUDGET VIOLATION" in error for error in errors), errors
    assert inventory_prod_count(production) > guard["MODULE_PRODUCTION_LINE_BUDGET"]
finally:
    for path in reversed(created_files):
        path.unlink(missing_ok=True)
    for directory in reversed(created_dirs):
        shutil.rmtree(directory, ignore_errors=True)
print(
    "  PASS: Guard 5 and inventory agree on production, inline cfg(test), "
    "tests.rs, *_tests.rs, example, and conformance files"
)
PY
PASS=$((PASS + 1))

echo "Test 34f: symlinked source directory rejection -> PASS"
python3 - "$GUARD" "$REPO_ROOT" <<'PY'
import contextlib
import io
import runpy
import sys
from pathlib import Path

policy = runpy.run_path(sys.argv[1])
root = Path(sys.argv[2]).resolve()
link = root / "crates/o3k-kernel/src/z_guard_symlink_dir"
assert not link.is_symlink()
link.symlink_to(root / "crates/o3k-kernel/src", target_is_directory=True)
try:
    try:
        policy["rust_source_files"]()
        raise AssertionError("symlinked source directory was not rejected")
    except RuntimeError as error:
        assert "SYMLINKED SOURCE DIRECTORY" in str(error), error
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        rc = policy["main"]()
    assert rc == 1, output.getvalue()
    assert "SYMLINKED SOURCE DIRECTORY" in output.getvalue(), output.getvalue()
finally:
    link.unlink(missing_ok=True)
print("  PASS: symlinked source directory is rejected with a clear error")
PY
PASS=$((PASS + 1))

echo "Test 34g: base-revision monotonic baseline enforcement -> PASS"
python3 - "$GUARD" "$REPO_ROOT" <<'PY'
import contextlib
import copy
import io
import json
import os
import runpy
import sys
import tempfile
from pathlib import Path
from unittest import mock

policy = runpy.run_path(sys.argv[1])
root = Path(sys.argv[2]).resolve()
func_globals = policy["main"].__globals__
assert func_globals["REPO_ROOT"] == root
budget = func_globals["MODULE_PRODUCTION_LINE_BUDGET"]
schema_version = func_globals["MODULE_LINE_BASELINE_SCHEMA_VERSION"]
metric = func_globals["MODULE_LINE_BASELINE_METRIC"]
ceiling_entries = func_globals["MODULE_LINE_BASELINE_CEILINGS"]
base_env = func_globals["MODULE_LINE_BASELINE_BASE_ENV"]


def baseline_doc(files):
    return {
        "schema_version": schema_version,
        "budget": budget,
        "metric": metric,
        "files": files,
    }


def write_json(path: Path, value) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def check_error(errors, needle):
    assert errors, f"expected error containing {needle!r}, got none"
    assert any(needle in error for error in errors), (needle, errors)


approved = max(ceiling_entries, key=ceiling_entries.get)
ceiling = ceiling_entries[approved]
validate = func_globals["_validate_module_baseline_monotonic"]

assert validate(None, {approved: ceiling}) == []
check_error(
    validate({}, {approved: ceiling}),
    "MODULE SIZE BASELINE REGRESSION",
)
check_error(
    validate({approved: ceiling - 200}, {approved: ceiling}),
    "MODULE SIZE BASELINE REGRESSION",
)
assert validate({approved: ceiling}, {approved: ceiling - 200}) == []
assert validate({approved: ceiling}, {}) == []
assert validate({approved: ceiling}, {approved: ceiling}) == []

resolve = func_globals["_resolve_module_baseline_base_revision"]
with mock.patch.dict(os.environ, {base_env: ""}):
    revision, error = resolve()
    assert revision is None and error and "set but empty" in error, (revision, error)
with mock.patch.dict(os.environ, {base_env: "-bad"}):
    revision, error = resolve()
    assert revision is None and error and "invalid base revision" in error, (
        revision,
        error,
    )

original_git_stdout = func_globals["_git_stdout"]
load_at_revision = func_globals["_load_module_line_baseline_at_revision"]


def with_git(responses, call):
    def fake_git(args):
        for prefix, result in responses:
            if tuple(args[: len(prefix)]) == prefix:
                return result
        raise AssertionError(f"unexpected git invocation: {args}")

    func_globals["_git_stdout"] = fake_git
    try:
        return call()
    finally:
        func_globals["_git_stdout"] = original_git_stdout


rel = func_globals["MODULE_LINE_BASELINE_REL"].as_posix()
commit = "a" * 40
missing_entries, missing_error = with_git(
    [
        (("rev-parse", "--verify"), (commit + "\n", None)),
        (("ls-tree", "-r"), ("", None)),
    ],
    lambda: load_at_revision("mock-base"),
)
assert (missing_entries, missing_error) == (None, None), (
    missing_entries,
    missing_error,
)
malformed_entries, malformed_error = with_git(
    [
        (("rev-parse", "--verify"), (commit + "\n", None)),
        (("ls-tree", "-r"), (rel + "\n", None)),
        (("show",), ("{not-json", None)),
    ],
    lambda: load_at_revision("mock-base"),
)
assert malformed_entries is None and malformed_error, malformed_error
assert "MODULE SIZE BASELINE UNVERIFIABLE" in malformed_error, malformed_error
assert "cannot read" in malformed_error, malformed_error
unresolved_entries, unresolved_error = with_git(
    [(("rev-parse", "--verify"), (None, "fatal: bad revision"))],
    lambda: load_at_revision("0" * 40),
)
assert unresolved_entries is None and unresolved_error, unresolved_error
assert "cannot resolve base revision" in unresolved_error, unresolved_error

original_baseline = func_globals["MODULE_LINE_BASELINE"]
original_ceilings = func_globals["MODULE_LINE_BASELINE_CEILINGS"]
original_predicate = func_globals["_is_default_module_baseline_path"]
original_resolve = func_globals["_resolve_module_baseline_base_revision"]
original_load_at = func_globals["_load_module_line_baseline_at_revision"]
real_document = json.loads(original_baseline.read_text(encoding="utf-8"))
real_files = real_document["files"]
probe = root / "crates/o3k-kernel/src/z_guard_monotonic_probe.rs"
probe_rel = str(probe.relative_to(root))
previous_state = {"entries": None, "error": None}


def write_probe(count: int) -> None:
    probe.write_text(
        "\n".join(f"pub fn z_monotonic_line_{i}() {{}}" for i in range(count))
        + "\n",
        encoding="utf-8",
    )
    func_globals["_production_source"].cache_clear()


def run_main(baseline_path: Path, ceilings: dict[str, int]) -> tuple[int, str]:
    func_globals["MODULE_LINE_BASELINE"] = baseline_path
    func_globals["MODULE_LINE_BASELINE_CEILINGS"] = ceilings
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        return policy["main"](), output.getvalue()


def set_previous(entries, error=None) -> None:
    previous_state["entries"] = entries
    previous_state["error"] = error


try:
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        func_globals["_is_default_module_baseline_path"] = lambda _path: True
        func_globals["_resolve_module_baseline_base_revision"] = (
            lambda: ("mock-base", None)
        )

        def fake_load_at(revision):
            assert revision == "mock-base", revision
            if previous_state["error"] is not None:
                return None, previous_state["error"]
            entries = previous_state["entries"]
            return (None if entries is None else copy.deepcopy(entries)), None

        func_globals["_load_module_line_baseline_at_revision"] = fake_load_at

        current = write_json(temp / "current.json", real_document)
        set_previous(None)
        rc, output = run_main(current, original_ceilings)
        assert rc == 0, output
        assert "GUARDRAIL CHECK PASSED" in output, output

        lowered_previous = copy.deepcopy(real_files)
        lowered_previous[approved] = max(budget + 1, ceiling - 200)
        set_previous(lowered_previous)
        rc, output = run_main(current, original_ceilings)
        assert rc == 1, output
        assert "MODULE SIZE BASELINE REGRESSION" in output, output
        assert approved in output, output

        set_previous(
            copy.deepcopy(real_files),
            error="MODULE SIZE BASELINE BASE UNVERIFIABLE: malformed previous",
        )
        rc, output = run_main(current, original_ceilings)
        assert rc == 1, output
        assert "MODULE SIZE BASELINE BASE UNVERIFIABLE" in output, output

        probe_ceilings = {**original_ceilings, probe_rel: 1650}
        write_probe(1550)
        ratcheted_files = copy.deepcopy(real_files)
        ratcheted_files[probe_rel] = 1550
        ratcheted_doc = write_json(
            temp / "ratcheted-probe.json", baseline_doc(ratcheted_files)
        )
        previous_with_probe = copy.deepcopy(real_files)
        previous_with_probe[probe_rel] = 1600
        set_previous(previous_with_probe)
        rc, output = run_main(ratcheted_doc, probe_ceilings)
        assert rc == 0, output
        assert "GUARDRAIL CHECK PASSED" in output, output

        write_probe(1500)
        removed_doc = write_json(temp / "removed-probe.json", real_document)
        set_previous(ratcheted_files)
        rc, output = run_main(removed_doc, probe_ceilings)
        assert rc == 0, output
        assert "GUARDRAIL CHECK PASSED" in output, output

        write_probe(1600)
        readded_files = copy.deepcopy(real_files)
        readded_files[probe_rel] = 1600
        readded_doc = write_json(
            temp / "readded-probe.json", baseline_doc(readded_files)
        )
        set_previous(copy.deepcopy(real_files))
        rc, output = run_main(readded_doc, probe_ceilings)
        assert rc == 1, output
        assert "MODULE SIZE BASELINE REGRESSION" in output, output
        assert "path added to baseline" in output, output
finally:
    probe.unlink(missing_ok=True)
    func_globals["_production_source"].cache_clear()
    func_globals["MODULE_LINE_BASELINE"] = original_baseline
    func_globals["MODULE_LINE_BASELINE_CEILINGS"] = original_ceilings
    func_globals["_is_default_module_baseline_path"] = original_predicate
    func_globals["_resolve_module_baseline_base_revision"] = original_resolve
    func_globals["_load_module_line_baseline_at_revision"] = original_load_at
    func_globals["_git_stdout"] = original_git_stdout
print(
    "  PASS: monotonic helper and full guard reject raised/readded baseline "
    "paths relative to base and allow decreases/removals/initial introduction"
)
PY
PASS=$((PASS + 1))

echo "Test 35: dependency cycle -> SKIP (requires isolated Cargo.toml fixture)"
echo "Test 36: weakened safety policy -> SKIP (requires isolated Cargo.toml fixture)"
echo
echo "=== Results ==="
echo "  PASS: $PASS"
echo "  FAIL: $FAIL"
if [ -n "$ERRORS" ]; then
    echo "  Errors:"
    echo -e "$ERRORS"
    exit 1
fi
echo "  All regression tests passed."

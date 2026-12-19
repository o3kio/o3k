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

echo "Test 34c: module budget baseline ratchet semantics -> PASS"
MODULE_PROBE="$REPO_ROOT/crates/o3k-kernel/src/z_guard_budget_probe.rs"
CLEANUP_FILES+=("$MODULE_PROBE")
python3 - "$GUARD" "$MODULE_PROBE" <<'PY'
import runpy
import sys
from pathlib import Path

policy = runpy.run_path(sys.argv[1])
root = policy["REPO_ROOT"]
probe = Path(sys.argv[2])
rel = str(probe.relative_to(root))


def write_oversized(count: int) -> None:
    probe.write_text(
        "\n".join(f"pub fn z_line_{i}() {{}}" for i in range(count)) + "\n",
        encoding="utf-8",
    )
    policy["_production_source"].cache_clear()


def evaluate(count: int, baseline: dict[str, int]) -> list[str]:
    write_oversized(count)
    return policy["evaluate_module_production_line_budget"]([probe], baseline)


try:
    errors = evaluate(1600, {})
    assert any("MODULE SIZE BUDGET VIOLATION" in error for error in errors), errors

    assert evaluate(1600, {rel: 1600}) == []

    errors = evaluate(1601, {rel: 1600})
    assert any("MODULE SIZE BUDGET REGRESSION" in error for error in errors), errors

    errors = evaluate(1600, {rel: 1601})
    assert any(
        "MODULE SIZE BASELINE STALE" in error and "decreased" in error
        for error in errors
    ), errors
    assert evaluate(1600, {rel: 1600}) == []

    errors = evaluate(1500, {rel: 1600})
    assert any(
        "MODULE SIZE BASELINE STALE" in error and "within budget" in error
        for error in errors
    ), errors

    errors = policy["evaluate_module_production_line_budget"]([], {rel: 1600})
    assert any("MODULE SIZE BASELINE STALE" in error for error in errors), errors
finally:
    probe.unlink(missing_ok=True)
print("  PASS: module budget baseline accept/growth/shrink/stale semantics")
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

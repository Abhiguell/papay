#!/usr/bin/env bash
# Runs the migrations + SQL tests against a disposable PostgreSQL database.
# Usage: PGHOST=... PGPORT=... PGUSER=postgres tests/run-sql-tests.sh
set -euo pipefail
cd "$(dirname "$0")/.."
DB="papay_test_$$"
createdb "$DB"
trap 'dropdb --if-exists "$DB" >/dev/null 2>&1 || true' EXIT
run() { psql -X -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "$1" 2>&1 | sed -n '/skipping/d; s/^.*NOTICE:  //p; /PASSED/p; /ERROR/p'; }
run tests/sql/00_supabase_stub.sql
for f in supabase/migrations/*.sql; do echo "-> applied $f"; run "$f"; done
out="$(run tests/sql/10_wallet_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "ALL SQL TESTS PASSED" || { echo "SQL TESTS FAILED"; exit 1; }
out="$(run tests/sql/20_training_payment_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "TRAINING PAYMENT TESTS PASSED" || { echo "TRAINING PAYMENT TESTS FAILED"; exit 1; }
out="$(run tests/sql/30_roles_admin_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "ROLE AND ADMIN TESTS PASSED" || { echo "ROLE AND ADMIN TESTS FAILED"; exit 1; }
out="$(run tests/sql/40_lab_gateway_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "LAB GATEWAY TESTS PASSED" || { echo "LAB GATEWAY TESTS FAILED"; exit 1; }
out="$(run tests/sql/50_security_events_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "SECURITY EVENT TESTS PASSED" || { echo "SECURITY EVENT TESTS FAILED"; exit 1; }
out="$(run tests/sql/60_security_attempts_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "SECURITY ATTEMPT TESTS PASSED" || { echo "SECURITY ATTEMPT TESTS FAILED"; exit 1; }
out="$(run tests/sql/70_attack_log_tests.sql || true)"; echo "$out"
echo "$out" | grep -q "ATTACK LOG TESTS PASSED" || { echo "ATTACK LOG TESTS FAILED"; exit 1; }

# Concurrency: 10 parallel QRIS payments of Rp 30.000 against a Rp 100.000 balance.
# Exactly 3 must succeed and the balance must end at Rp 10.000.
U=11111111-1111-1111-1111-111111111111
psql -X -q -d "$DB" -c "update public.wallets set balance = 100000 where user_id = '$U'; delete from public.transactions where wallet_id = (select id from public.wallets where user_id = '$U');" >/dev/null
for i in $(seq 1 10); do
  psql -X -q -t -d "$DB" -c "set role authenticated; select set_config('request.jwt.claims', '{\"sub\":\"$U\"}', false); select public.pay_qris('MINIKITA', 30000, 'concurrent-$i-key') is not null;" >/dev/null 2>&1 &
done
wait
ok=$(psql -X -t -A -d "$DB" -c "select count(*) from public.transactions where idempotency_key like 'concurrent-%'")
bal=$(psql -X -t -A -d "$DB" -c "select balance from public.wallets where user_id = '$U'")
echo "concurrency: $ok successful payments, final balance $bal"
[ "$ok" = "3" ] && [ "$bal" = "10000.00" ] && echo "PASS: concurrent double-spend prevented" || { echo "FAIL: concurrency"; exit 1; }

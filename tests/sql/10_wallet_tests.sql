-- Papay database tests: RLS, privileges and financial RPC behaviour.
-- Run with tests/run-sql-tests.sh (uses a disposable local PostgreSQL).
\set ON_ERROR_STOP 1
\set QUIET 1

create schema t;
grant usage on schema t to anon, authenticated;

create function t.ok(cond boolean, label text) returns void language plpgsql as $$
begin
  if cond is distinct from true then raise exception 'FAIL: %', label; end if;
  raise notice 'PASS: %', label;
end $$;

create function t.fails(stmt text, pattern text, label text) returns void language plpgsql as $$
begin
  begin
    execute stmt;
  exception when others then
    if sqlerrm ilike '%' || pattern || '%' then
      raise notice 'PASS: % (%)', label, sqlerrm;
      return;
    end if;
    raise exception 'FAIL: % - unexpected error: %', label, sqlerrm;
  end;
  raise exception 'FAIL: % - statement succeeded but should have failed', label;
end $$;
grant execute on all functions in schema t to anon, authenticated;

-- ---------------------------------------------------------------------------
-- Users (signup trigger must create profile + wallet + notification)
-- ---------------------------------------------------------------------------
insert into auth.users (id, email, raw_user_meta_data) values
  ('11111111-1111-1111-1111-111111111111', 'Alice@Papay.test', '{"full_name":"Alice Putri"}'),
  ('22222222-2222-2222-2222-222222222222', 'bob@papay.test',   '{"full_name":"Bob Santoso"}'),
  ('33333333-3333-3333-3333-333333333333', 'carol@papay.test', '{}');

select t.ok((select count(*) from public.profiles) = 3, 'signup trigger creates profiles');
select t.ok((select count(*) from public.wallets where balance = 0) = 3, 'signup trigger creates zero-balance wallets');
select t.ok((select email from public.profiles where id = '11111111-1111-1111-1111-111111111111') = 'alice@papay.test', 'email stored lowercase');
select t.ok((select full_name from public.profiles where id = '33333333-3333-3333-3333-333333333333') = 'carol', 'missing name falls back to email prefix');
select t.ok((select count(*) from public.notifications) = 3, 'welcome notifications created');

-- ---------------------------------------------------------------------------
-- Anonymous role has no access at all
-- ---------------------------------------------------------------------------
set role anon;
select t.fails('select * from public.wallets', 'permission denied', 'anon cannot read wallets');
select t.fails($$select public.topup_wallet(50000, 'ewallet', 'DANA', 'anon-key-123')$$, 'permission denied', 'anon cannot call topup');
reset role;

-- ---------------------------------------------------------------------------
-- Alice
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);

select t.ok((select count(*) from public.profiles) = 1, 'alice sees only her profile');
select t.ok((select count(*) from public.wallets) = 1, 'alice sees only her wallet');
select t.ok((select count(*) from public.notifications) = 1, 'alice sees only her notifications');

-- Direct balance manipulation must be impossible
select t.fails($$update public.wallets set balance = 999999999$$, 'permission denied', 'cannot update wallet balance directly');
select t.fails($$insert into public.wallets (user_id, balance) values ('11111111-1111-1111-1111-111111111111', 5)$$, 'permission denied', 'cannot insert wallet');
select t.fails($$insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount, balance_after, description, payment_method)
                 select id, 'FAKE1', 'topup', 'credit', 1000000, 1000000, 'fake', 'x' from public.wallets$$, 'permission denied', 'cannot forge transaction');
select t.fails($$update public.profiles set email = 'hacker@x.test'$$, 'permission denied', 'cannot change profile email');
select t.fails($$select private.dev_credit_wallet('alice@papay.test', 1000000)$$, 'permission denied', 'cannot call private dev helper');

-- Allowed profile update
update public.profiles set full_name = 'Alice Putri W', phone = '081234567890';
select t.ok((select full_name from public.profiles) = 'Alice Putri W', 'profile name updatable');

-- Amount validation
select t.fails($$select public.topup_wallet(5000, 'ewallet', 'DANA', 'key-small-01')$$, 'minimal Rp 10.000', 'topup below minimum rejected');
select t.fails($$select public.topup_wallet(20000000, 'ewallet', 'DANA', 'key-big-0001')$$, 'maksimal Rp 10.000.000', 'topup above maximum rejected');
select t.fails($$select public.topup_wallet(10000.5, 'ewallet', 'DANA', 'key-frac-001')$$, 'bilangan bulat', 'fractional amount rejected');
select t.fails($$select public.topup_wallet(-10000, 'ewallet', 'DANA', 'key-neg-0001')$$, 'minimal', 'negative amount rejected');
select t.fails($$select public.topup_wallet(10000, 'crypto', 'X', 'key-meth-001')$$, 'tidak didukung', 'unknown method rejected');
select t.fails($$select public.topup_wallet(10000, 'ewallet', 'DANA', 'short')$$, 'Kunci transaksi', 'bad idempotency key rejected');

-- Successful top up + idempotent replay
select t.ok((public.topup_wallet(250000, 'ewallet', 'DANA', 'alice-topup-0001') ->> 'wallet_balance')::numeric = 250000, 'topup credits wallet');
select t.ok((public.topup_wallet(250000, 'ewallet', 'DANA', 'alice-topup-0001') ->> 'duplicate')::boolean, 'replayed key flagged duplicate');
select t.ok((select balance from public.wallets) = 250000, 'replayed key did not double credit');
select t.ok((select count(*) from public.transactions) = 1, 'single ledger row after replay');
select t.ok((select count(*) from public.top_up_requests where status = 'success') = 1, 'top up request recorded');

-- QRIS
select t.fails($$select public.pay_qris('NOPE', 10000, 'alice-qr-00001')$$, 'tidak ditemukan', 'unknown merchant rejected');
select t.fails($$select public.pay_qris('KOPISENJA', 300000, 'alice-qr-00002')$$, 'Saldo tidak mencukupi', 'qris insufficient funds');
select t.ok((public.pay_qris('kopisenja', 75000, 'alice-qr-00003') ->> 'merchant_name') = 'Kopi Senja', 'qris payment ok');
select t.ok((select balance from public.wallets) = 175000, 'qris debited');

-- Withdraw
select t.fails($$select public.withdraw_wallet(50000, 'BCA', '12ab', 'alice-wd-00001')$$, '6-20 digit', 'invalid account number rejected');
select t.fails($$select public.withdraw_wallet(500000, 'BCA', '1234567890', 'alice-wd-00002')$$, 'Saldo tidak mencukupi', 'withdraw insufficient');
select t.ok((public.withdraw_wallet(25000, 'BCA', '1234567890', 'alice-wd-00003') ->> 'description') like '%****7890', 'withdraw ok and account masked');
select t.ok((select balance from public.wallets) = 150000, 'withdraw debited');

-- Transfer
select t.ok((select is_self from public.find_recipient('ALICE@papay.test')), 'find_recipient flags self');
select t.ok((select full_name from public.find_recipient('bob@papay.test')) = 'Bob Santoso', 'find_recipient returns name');
select t.ok((select count(*) from public.find_recipient('nobody@papay.test')) = 0, 'find_recipient unknown returns empty');
select t.fails($$select public.transfer_funds('alice@papay.test', 10000, null, 'alice-tf-00001')$$, 'akun sendiri', 'self transfer rejected');
select t.fails($$select public.transfer_funds('ghost@papay.test', 10000, null, 'alice-tf-00002')$$, 'tidak terdaftar', 'unknown recipient rejected');
select t.fails($$select public.transfer_funds('bob@papay.test', 150001, null, 'alice-tf-00003')$$, 'Saldo tidak mencukupi', 'transfer insufficient');
select t.ok((public.transfer_funds('bob@papay.test', 50000, 'Makan siang', 'alice-tf-00004') ->> 'wallet_balance')::numeric = 100000, 'transfer ok');
select t.ok((public.transfer_funds('bob@papay.test', 50000, 'Makan siang', 'alice-tf-00004') ->> 'duplicate')::boolean, 'transfer replay is duplicate');
select t.ok((select balance from public.wallets) = 100000, 'transfer replay not double-debited');
select t.ok((select count(*) from public.transfer_requests) = 1, 'alice sees her transfer request');
select t.ok((select count(*) from public.transactions) = 4, 'alice ledger has 4 rows');

-- Payment methods: own only
insert into public.payment_methods (user_id, method_type, provider_name, account_reference)
values ('11111111-1111-1111-1111-111111111111', 'bank', 'BCA', '1234567890');
select t.fails($$insert into public.payment_methods (user_id, method_type, provider_name, account_reference)
                 values ('22222222-2222-2222-2222-222222222222', 'bank', 'BNI', '9876543210')$$, 'row-level security', 'cannot add method for another user');

reset role;

-- ---------------------------------------------------------------------------
-- Bob: received money, cannot see Alice's data
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select t.ok((select balance from public.wallets) = 50000, 'bob received transfer');
select t.ok((select count(*) from public.transactions) = 1, 'bob sees only his ledger row');
select t.ok((select transaction_type from public.transactions) = 'transfer_in', 'bob row is transfer_in');
select t.ok((select count(*) from public.payment_methods) = 0, 'bob cannot see alice payment methods');
select t.ok((select count(*) from public.notifications where title = 'Dana masuk') = 1, 'bob notified');
select t.ok((select count(*) from public.transfer_requests) = 1, 'bob sees transfer as recipient');
select t.ok(public.mark_all_notifications_read() = 2, 'mark all read updates own rows');
delete from public.notifications;  -- RLS limits this to bob
select t.ok((select count(*) from public.notifications) = 0, 'bob deleted his notifications');
select t.fails($$update public.notifications set title = 'x'$$, 'permission denied', 'notification title not editable');
reset role;

select t.ok((select count(*) from public.notifications where user_id = '11111111-1111-1111-1111-111111111111') >= 5, 'alice notifications untouched by bob');

-- ---------------------------------------------------------------------------
-- Ledger integrity: sum of ledger == balance for every wallet
-- ---------------------------------------------------------------------------
select t.ok(not exists (
  select 1 from public.wallets w
   where w.balance <> coalesce((select sum(case when direction = 'credit' then amount else -amount end)
                                  from public.transactions x where x.wallet_id = w.id), 0)
), 'ledger sums match balances');

-- Table constraint is the last line of defence against negative balances
select t.fails($$update public.wallets set balance = -1 where user_id = '33333333-3333-3333-3333-333333333333'$$,
               'wallets_balance_non_negative', 'negative balance blocked by constraint');

-- Dev helper works for the database owner
select t.ok((private.dev_credit_wallet('carol@papay.test', 250000) ->> 'wallet_balance')::numeric = 250000, 'dev credit helper works for owner');

\echo 'ALL SQL TESTS PASSED'

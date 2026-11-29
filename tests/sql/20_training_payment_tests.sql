-- Tests for migration 0004: training ransom payments and refunds.
-- Runs after 10_wallet_tests.sql (reuses its users and the t.* helpers).
\set ON_ERROR_STOP 1
\set QUIET 1

select t.ok((select is_training from public.merchants where code = 'SECLABTRAIN'), 'training merchant exists');
select t.ok(not (select is_training from public.merchants where code = 'KOPISENJA'), 'demo merchants are not training');

-- Give Bob some balance to work with.
select private.dev_credit_wallet('bob@papay.test', 200000, 'Saldo tes training');

set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);

-- Training payment through the normal QRIS path
select t.ok((public.pay_qris('SECLABTRAIN', 75000, 'bob-ransom-0001') ->> 'description') like 'Simulasi tebusan%', 'training payment labelled');
select t.ok((select reference_id is not null from public.transactions where idempotency_key = 'bob-ransom-0001'), 'training payment references merchant');
-- Ordinary payment unchanged
select t.ok((public.pay_qris('KOPISENJA', 10000, 'bob-coffee-0001') ->> 'description') = 'Pembayaran QRIS', 'normal QRIS unchanged');
select t.ok((select reference_id is null from public.transactions where idempotency_key = 'bob-coffee-0001'), 'normal payment has no reference');

-- Refund rules
select t.fails(format('select public.refund_training_payment(%L, %L)',
  (select id from public.transactions where idempotency_key = 'bob-coffee-0001'), 'bob-refund-bad1'),
  'Hanya pembayaran simulasi', 'cannot refund a normal payment');

select t.ok((select balance from public.wallets) = 165000, 'balance after both payments');
select t.ok((public.refund_training_payment(
  (select id from public.transactions where idempotency_key = 'bob-ransom-0001'), 'bob-refund-0001') ->> 'transaction_type') = 'refund',
  'training payment refunded');
select t.ok((select balance from public.wallets) = 240000, 'refund credited back');
select t.ok((public.refund_training_payment(
  (select id from public.transactions where idempotency_key = 'bob-ransom-0001'), 'bob-refund-0001') ->> 'duplicate')::boolean,
  'refund replay is idempotent');
select t.fails(format('select public.refund_training_payment(%L, %L)',
  (select id from public.transactions where idempotency_key = 'bob-ransom-0001'), 'bob-refund-0002'),
  'sudah dikembalikan', 'second refund with a new key is refused');
select t.ok((select balance from public.wallets) = 240000, 'no double refund');
select t.fails($$select public.refund_training_payment(null, 'bob-refund-null')$$, 'wajib', 'null transaction rejected');
select t.fails($$insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount, balance_after, description, payment_method)
                 select id, 'FAKERF1', 'refund', 'credit', 1, 1, 'x', 'x' from public.wallets$$, 'permission denied', 'cannot insert refund directly');
reset role;

-- Alice cannot refund Bob's training payment (id captured as admin; RLS hides it from Alice)
select id as bob_ransom_id from public.transactions where idempotency_key = 'bob-ransom-0001' \gset
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.fails(format('select public.refund_training_payment(%L, %L)', :'bob_ransom_id', 'alice-steal-01'),
  'Hanya pembayaran simulasi', 'cannot refund another user''s payment');
reset role;

-- Database-level guard: a second refund row for the same payment is impossible
select t.fails(format($q$insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
  balance_after, description, payment_method, reference_id)
  select wallet_id, 'DUPREF1', 'refund', 'credit', amount, 1, 'x', 'x', %L from public.transactions where idempotency_key = 'bob-ransom-0001'$q$,
  (select id from public.transactions where idempotency_key = 'bob-ransom-0001')),
  'transactions_one_refund_per_payment', 'unique index blocks duplicate refunds');

select t.ok(not exists (
  select 1 from public.wallets w
   where w.balance <> coalesce((select sum(case when direction = 'credit' then amount else -amount end)
                                  from public.transactions x where x.wallet_id = w.id), 0)
), 'ledger still matches balances after training payments and refunds');

\echo 'TRAINING PAYMENT TESTS PASSED'

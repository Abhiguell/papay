-- =============================================================================
-- Papay Security Lab - training ransom payments (optional feature)
--
-- When LAB_REAL_PAYMENT=true, the Security Lab's simulated ransom demand sends
-- the user to Papay's normal QRIS payment page, paying a dedicated TRAINING
-- merchant. This migration:
--   1. marks merchants as training merchants (hidden from the QR demo list);
--   2. adds the "Papay Security Lab (Training)" merchant;
--   3. labels training payments clearly in the transaction history;
--   4. adds a 'refund' transaction type and refund_training_payment(), which
--      returns a training payment to the payer exactly once.
-- Ordinary QRIS payments, transfers, top ups and withdrawals are unchanged.
-- =============================================================================

alter table public.merchants add column if not exists is_training boolean not null default false;

insert into public.merchants (code, name, category, city, is_training)
values ('SECLABTRAIN', 'Papay Security Lab (Training)', 'Simulasi Training', 'Lokal', true)
on conflict (code) do update set is_training = true, name = excluded.name, category = excluded.category;

-- 'refund' is a credit back to the payer of a training payment.
alter table public.transactions drop constraint if exists transactions_transaction_type_check;
alter table public.transactions add constraint transactions_transaction_type_check
  check (transaction_type in ('topup','withdraw','transfer_in','transfer_out','payment','refund'));

alter table public.transactions drop constraint if exists transactions_direction_matches_type;
alter table public.transactions add constraint transactions_direction_matches_type check (
  (transaction_type in ('topup','transfer_in','refund') and direction = 'credit') or
  (transaction_type in ('withdraw','transfer_out','payment') and direction = 'debit')
);

-- At most one refund per original payment, enforced by the database itself.
create unique index if not exists transactions_one_refund_per_payment
  on public.transactions (reference_id) where transaction_type = 'refund';

-- ---------------------------------------------------------------------------
-- pay_qris: identical to 0003, plus training labelling (description,
-- reference_id = training merchant id, notification text).
-- ---------------------------------------------------------------------------
create or replace function public.pay_qris(
  p_merchant_code text,
  p_amount numeric,
  p_idempotency_key text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_uid       uuid := private.require_uid();
  v_wallet    public.wallets;
  v_merchant  public.merchants;
  v_tx        public.transactions;
begin
  perform private.validate_key(p_idempotency_key);
  p_amount := private.validate_amount(p_amount, 1000, 5000000);

  select * into v_merchant from public.merchants
   where code = upper(trim(coalesce(p_merchant_code, ''))) and is_active;
  if not found then
    raise exception 'Merchant QRIS tidak ditemukan.' using errcode = 'P0002';
  end if;

  v_wallet := private.lock_own_wallet(v_uid);

  select * into v_tx from public.transactions
   where wallet_id = v_wallet.id and idempotency_key = p_idempotency_key;
  if found then
    return private.tx_result(v_tx, v_wallet.balance, true);
  end if;

  if v_wallet.balance < p_amount then
    raise exception 'Saldo tidak mencukupi.' using errcode = 'P0001', hint = 'INSUFFICIENT_FUNDS';
  end if;

  update public.wallets set balance = balance - p_amount
   where id = v_wallet.id
  returning * into v_wallet;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, merchant_name, payment_method,
                                   status, reference_id, idempotency_key)
  values (v_wallet.id, private.new_tx_code('QR'), 'payment', 'debit', p_amount, v_wallet.balance,
          case when v_merchant.is_training
               then 'Simulasi tebusan - Papay Security Lab (training)'
               else 'Pembayaran QRIS' end,
          v_merchant.name, 'QRIS', 'success',
          case when v_merchant.is_training then v_merchant.id end,
          p_idempotency_key)
  returning * into v_tx;

  if v_merchant.is_training then
    perform private.notify(v_uid, 'Simulasi tebusan dibayar',
      'Pembayaran training ' || private.format_idr(p_amount) || ' ke ' || v_merchant.name ||
      ' berhasil. Saldo ini bisa dikembalikan sekali lewat Riwayat.', 'transaction');
  else
    perform private.notify(v_uid, 'Pembayaran berhasil',
      'Pembayaran ' || private.format_idr(p_amount) || ' ke ' || v_merchant.name || ' berhasil.', 'transaction');
  end if;

  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- Refund a training payment back to the caller's own wallet, once.
-- Only payments to a merchant with is_training = true qualify.
-- ---------------------------------------------------------------------------
create or replace function public.refund_training_payment(
  p_transaction_id uuid,
  p_idempotency_key text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_uid     uuid := private.require_uid();
  v_wallet  public.wallets;
  v_orig    public.transactions;
  v_tx      public.transactions;
begin
  perform private.validate_key(p_idempotency_key);
  if p_transaction_id is null then
    raise exception 'Transaksi wajib diisi.' using errcode = '22023';
  end if;

  v_wallet := private.lock_own_wallet(v_uid);

  select * into v_tx from public.transactions
   where wallet_id = v_wallet.id and idempotency_key = p_idempotency_key;
  if found then
    return private.tx_result(v_tx, v_wallet.balance, true);
  end if;

  select t.* into v_orig
    from public.transactions t
    join public.merchants m on m.id = t.reference_id and m.is_training
   where t.id = p_transaction_id
     and t.wallet_id = v_wallet.id
     and t.transaction_type = 'payment'
     and t.status = 'success';
  if not found then
    raise exception 'Hanya pembayaran simulasi tebusan milik Anda yang bisa dikembalikan.' using errcode = 'P0002';
  end if;

  if exists (select 1 from public.transactions where transaction_type = 'refund' and reference_id = v_orig.id) then
    raise exception 'Pembayaran training ini sudah dikembalikan.' using errcode = '23505';
  end if;

  if v_wallet.balance + v_orig.amount > 100000000 then
    raise exception 'Refund melebihi batas saldo maksimum.' using errcode = '22023';
  end if;

  update public.wallets set balance = balance + v_orig.amount
   where id = v_wallet.id
  returning * into v_wallet;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, merchant_name, payment_method,
                                   status, reference_id, idempotency_key)
  values (v_wallet.id, private.new_tx_code('RF'), 'refund', 'credit', v_orig.amount, v_wallet.balance,
          'Refund simulasi tebusan (Papay Security Lab)', v_orig.merchant_name, 'Refund Training',
          'success', v_orig.id, p_idempotency_key)
  returning * into v_tx;

  perform private.notify(v_uid, 'Saldo training dikembalikan',
    private.format_idr(v_orig.amount) || ' dari simulasi tebusan telah dikembalikan ke wallet Anda.', 'transaction');

  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

revoke all on function public.refund_training_payment(uuid, text) from public, anon;
grant execute on function public.refund_training_payment(uuid, text) to authenticated;

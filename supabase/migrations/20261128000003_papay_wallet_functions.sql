-- =============================================================================
-- Papay — financial RPC functions (SIMULATION ONLY)
--
-- Every money-moving operation goes through one of these functions:
--   public.topup_wallet      public.withdraw_wallet
--   public.transfer_funds    public.pay_qris
--
-- Guarantees provided by each function:
--   1. The caller is authenticated (auth.uid() is required).
--   2. The amount is validated (whole Rupiah, min/max limits).
--   3. The wallet row is locked FOR UPDATE before reading the balance.
--   4. Balances can never go negative (check + table constraint).
--   5. An idempotency key makes retries safe: the same key returns the original
--      result instead of charging twice.
--   6. The function body is a single database transaction: any exception rolls
--      back every insert/update made by the call.
--   7. A ledger row (public.transactions) is written for every movement.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- Private helpers
-- ---------------------------------------------------------------------------
create or replace function private.require_uid()
returns uuid language plpgsql stable set search_path = '' as $$
declare
  v_uid uuid := auth.uid();
begin
  if v_uid is null then
    raise exception 'Sesi tidak valid. Silakan login kembali.' using errcode = '28000';
  end if;
  return v_uid;
end;
$$;

create or replace function private.format_idr(p numeric)
returns text language sql immutable set search_path = '' as $$
  select 'Rp ' || replace(to_char(p, 'FM999,999,999,999,990'), ',', '.');
$$;

create or replace function private.validate_amount(p_amount numeric, p_min numeric, p_max numeric)
returns numeric language plpgsql immutable set search_path = '' as $$
begin
  if p_amount is null then
    raise exception 'Nominal wajib diisi.' using errcode = '22023';
  end if;
  if p_amount <> trunc(p_amount) then
    raise exception 'Nominal harus berupa bilangan bulat Rupiah.' using errcode = '22023';
  end if;
  if p_amount < p_min then
    raise exception 'Nominal minimal %.', private.format_idr(p_min) using errcode = '22023';
  end if;
  if p_amount > p_max then
    raise exception 'Nominal maksimal %.', private.format_idr(p_max) using errcode = '22023';
  end if;
  return p_amount;
end;
$$;

create or replace function private.validate_key(p_key text)
returns void language plpgsql immutable set search_path = '' as $$
begin
  if p_key is null or char_length(p_key) not between 8 and 100 then
    raise exception 'Kunci transaksi tidak valid.' using errcode = '22023';
  end if;
end;
$$;

create or replace function private.new_tx_code(p_prefix text)
returns text language sql volatile set search_path = '' as $$
  select p_prefix || to_char(now() at time zone 'Asia/Jakarta', 'YYMMDD')
         || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10));
$$;

create or replace function private.tx_result(p_tx public.transactions, p_balance numeric, p_duplicate boolean)
returns jsonb language sql stable set search_path = '' as $$
  select to_jsonb(p_tx) || jsonb_build_object('wallet_balance', p_balance, 'duplicate', p_duplicate);
$$;

-- Lock and return the caller's wallet.
create or replace function private.lock_own_wallet(p_uid uuid)
returns public.wallets language plpgsql set search_path = '' as $$
declare
  v_wallet public.wallets;
begin
  select * into v_wallet from public.wallets where user_id = p_uid for update;
  if not found then
    raise exception 'Wallet tidak ditemukan.' using errcode = 'P0002';
  end if;
  return v_wallet;
end;
$$;

create or replace function private.notify(p_user uuid, p_title text, p_message text, p_category text)
returns void language plpgsql set search_path = '' as $$
begin
  insert into public.notifications (user_id, title, message, category)
  values (p_user, p_title, p_message, p_category);
end;
$$;

-- ---------------------------------------------------------------------------
-- Top up (simulated). Limits: Rp 10.000 – Rp 10.000.000 per transaction.
-- ---------------------------------------------------------------------------
create or replace function public.topup_wallet(
  p_amount numeric,
  p_payment_method text,
  p_provider text,
  p_idempotency_key text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_uid     uuid := private.require_uid();
  v_wallet  public.wallets;
  v_tx      public.transactions;
  v_req_id  uuid;
  v_label   text;
begin
  perform private.validate_key(p_idempotency_key);
  p_amount := private.validate_amount(p_amount, 10000, 10000000);

  if p_payment_method is null or p_payment_method not in ('ewallet', 'bank_transfer', 'virtual_account') then
    raise exception 'Metode top up tidak didukung.' using errcode = '22023';
  end if;
  p_provider := nullif(trim(coalesce(p_provider, '')), '');
  if p_provider is null or char_length(p_provider) > 50 then
    raise exception 'Penyedia pembayaran tidak valid.' using errcode = '22023';
  end if;

  v_wallet := private.lock_own_wallet(v_uid);

  -- Idempotency: return the original result for a repeated key.
  select * into v_tx from public.transactions
   where wallet_id = v_wallet.id and idempotency_key = p_idempotency_key;
  if found then
    return private.tx_result(v_tx, v_wallet.balance, true);
  end if;

  if v_wallet.balance + p_amount > 100000000 then
    raise exception 'Top up melebihi batas saldo maksimum Rp 100.000.000.' using errcode = '22023';
  end if;

  v_label := case p_payment_method
               when 'ewallet' then 'E-Wallet'
               when 'bank_transfer' then 'Transfer Bank'
               else 'Virtual Account' end;

  insert into public.top_up_requests (user_id, amount, payment_method, provider_name, status, idempotency_key)
  values (v_uid, p_amount, p_payment_method, p_provider, 'pending', p_idempotency_key)
  returning id into v_req_id;

  update public.wallets set balance = balance + p_amount
   where id = v_wallet.id
  returning * into v_wallet;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, payment_method, status, reference_id,
                                   idempotency_key)
  values (v_wallet.id, private.new_tx_code('TU'), 'topup', 'credit', p_amount, v_wallet.balance,
          'Top Up via ' || p_provider, v_label || ' - ' || p_provider, 'success', v_req_id,
          p_idempotency_key)
  returning * into v_tx;

  update public.top_up_requests set status = 'success' where id = v_req_id;

  perform private.notify(v_uid, 'Top up berhasil',
    'Saldo ' || private.format_idr(p_amount) || ' via ' || p_provider || ' telah masuk ke wallet Anda.',
    'transaction');

  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- Withdraw (simulated). Limits: Rp 10.000 – Rp 10.000.000.
-- ---------------------------------------------------------------------------
create or replace function public.withdraw_wallet(
  p_amount numeric,
  p_bank_name text,
  p_account_number text,
  p_idempotency_key text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_uid     uuid := private.require_uid();
  v_wallet  public.wallets;
  v_tx      public.transactions;
  v_masked  text;
begin
  perform private.validate_key(p_idempotency_key);
  p_amount := private.validate_amount(p_amount, 10000, 10000000);

  p_bank_name := nullif(trim(coalesce(p_bank_name, '')), '');
  if p_bank_name is null or char_length(p_bank_name) > 50 then
    raise exception 'Nama bank tidak valid.' using errcode = '22023';
  end if;
  if p_account_number is null or p_account_number !~ '^[0-9]{6,20}$' then
    raise exception 'Nomor rekening harus 6-20 digit angka.' using errcode = '22023';
  end if;
  v_masked := p_bank_name || ' ****' || right(p_account_number, 4);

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
                                   balance_after, description, counterparty_name, payment_method,
                                   status, idempotency_key)
  values (v_wallet.id, private.new_tx_code('WD'), 'withdraw', 'debit', p_amount, v_wallet.balance,
          'Tarik saldo ke ' || v_masked, v_masked, 'Rekening Bank', 'success', p_idempotency_key)
  returning * into v_tx;

  perform private.notify(v_uid, 'Tarik saldo berhasil',
    private.format_idr(p_amount) || ' sedang dikirim ke ' || v_masked || ' (simulasi).', 'transaction');

  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- Recipient lookup for transfers (returns name only, never wallet data).
-- ---------------------------------------------------------------------------
create or replace function public.find_recipient(p_email text)
returns table (full_name text, email text, is_self boolean)
language plpgsql stable security definer set search_path = '' as $$
declare
  v_uid uuid := private.require_uid();
begin
  if p_email is null or p_email !~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    raise exception 'Format email tidak valid.' using errcode = '22023';
  end if;
  return query
    select p.full_name, p.email, (p.id = v_uid)
      from public.profiles p
     where lower(p.email) = lower(trim(p_email))
     limit 1;
end;
$$;

-- ---------------------------------------------------------------------------
-- Transfer between Papay users. Limits: Rp 1.000 – Rp 25.000.000.
-- ---------------------------------------------------------------------------
create or replace function public.transfer_funds(
  p_recipient_email text,
  p_amount numeric,
  p_note text,
  p_idempotency_key text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_uid             uuid := private.require_uid();
  v_sender          public.wallets;
  v_recipient       public.wallets;
  v_recipient_id    uuid;
  v_recipient_wid   uuid;
  v_recipient_name  text;
  v_sender_name     text;
  v_tx_out          public.transactions;
  v_req_id          uuid;
  v_desc_note       text;
begin
  perform private.validate_key(p_idempotency_key);
  p_amount := private.validate_amount(p_amount, 1000, 25000000);
  p_note := nullif(trim(coalesce(p_note, '')), '');
  if p_note is not null and char_length(p_note) > 100 then
    raise exception 'Catatan maksimal 100 karakter.' using errcode = '22023';
  end if;

  select p.id, p.full_name, w.id into v_recipient_id, v_recipient_name, v_recipient_wid
    from public.profiles p join public.wallets w on w.user_id = p.id
   where lower(p.email) = lower(trim(coalesce(p_recipient_email, '')));
  if not found then
    raise exception 'Penerima tidak terdaftar di Papay.' using errcode = 'P0002';
  end if;
  if v_recipient_id = v_uid then
    raise exception 'Tidak dapat transfer ke akun sendiri.' using errcode = '22023';
  end if;

  -- Lock both wallets in a deterministic order to avoid deadlocks.
  perform 1 from public.wallets
   where id in (v_recipient_wid, (select id from public.wallets where user_id = v_uid))
   order by id
   for update;

  select * into v_sender from public.wallets where user_id = v_uid;
  if not found then
    raise exception 'Wallet tidak ditemukan.' using errcode = 'P0002';
  end if;

  select * into v_tx_out from public.transactions
   where wallet_id = v_sender.id and idempotency_key = p_idempotency_key;
  if found then
    return private.tx_result(v_tx_out, v_sender.balance, true);
  end if;

  if v_sender.balance < p_amount then
    raise exception 'Saldo tidak mencukupi.' using errcode = 'P0001', hint = 'INSUFFICIENT_FUNDS';
  end if;

  select * into v_recipient from public.wallets where id = v_recipient_wid;
  if v_recipient.balance + p_amount > 100000000 then
    raise exception 'Saldo penerima akan melebihi batas maksimum.' using errcode = '22023';
  end if;

  select full_name into v_sender_name from public.profiles where id = v_uid;
  v_desc_note := coalesce(' - ' || p_note, '');

  insert into public.transfer_requests (sender_wallet_id, recipient_wallet_id, amount, note, status, idempotency_key)
  values (v_sender.id, v_recipient.id, p_amount, p_note, 'pending', p_idempotency_key)
  returning id into v_req_id;

  update public.wallets set balance = balance - p_amount where id = v_sender.id returning * into v_sender;
  update public.wallets set balance = balance + p_amount where id = v_recipient.id returning * into v_recipient;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, counterparty_name, payment_method,
                                   status, reference_id, idempotency_key)
  values (v_sender.id, private.new_tx_code('TF'), 'transfer_out', 'debit', p_amount, v_sender.balance,
          'Transfer ke ' || v_recipient_name || v_desc_note, v_recipient_name, 'Saldo Papay',
          'success', v_req_id, p_idempotency_key)
  returning * into v_tx_out;

  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, counterparty_name, payment_method,
                                   status, reference_id)
  values (v_recipient.id, private.new_tx_code('TF'), 'transfer_in', 'credit', p_amount, v_recipient.balance,
          'Transfer dari ' || v_sender_name || v_desc_note, v_sender_name, 'Saldo Papay',
          'success', v_req_id);

  update public.transfer_requests set status = 'success' where id = v_req_id;

  perform private.notify(v_uid, 'Transfer berhasil',
    private.format_idr(p_amount) || ' telah dikirim ke ' || v_recipient_name || '.', 'transaction');
  perform private.notify(v_recipient_id, 'Dana masuk',
    'Anda menerima ' || private.format_idr(p_amount) || ' dari ' || v_sender_name || '.', 'transaction');

  return private.tx_result(v_tx_out, v_sender.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- QRIS payment to a demo merchant. Limits: Rp 1.000 – Rp 5.000.000.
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
                                   status, idempotency_key)
  values (v_wallet.id, private.new_tx_code('QR'), 'payment', 'debit', p_amount, v_wallet.balance,
          'Pembayaran QRIS', v_merchant.name, 'QRIS', 'success', p_idempotency_key)
  returning * into v_tx;

  perform private.notify(v_uid, 'Pembayaran berhasil',
    'Pembayaran ' || private.format_idr(p_amount) || ' ke ' || v_merchant.name || ' berhasil.', 'transaction');

  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- Mark every notification of the caller as read (convenience RPC).
-- ---------------------------------------------------------------------------
create or replace function public.mark_all_notifications_read()
returns integer language plpgsql security invoker set search_path = '' as $$
declare
  v_count integer;
begin
  update public.notifications set is_read = true
   where user_id = (select auth.uid()) and not is_read;
  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

-- ---------------------------------------------------------------------------
-- Developer-only helper to give a demo account a starting balance.
-- NOT callable from the frontend: run it in the Supabase SQL editor.
-- ---------------------------------------------------------------------------
create or replace function private.dev_credit_wallet(p_email text, p_amount numeric, p_description text default 'Saldo awal demo')
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_wallet public.wallets;
  v_tx     public.transactions;
begin
  p_amount := private.validate_amount(p_amount, 1, 100000000);
  select w.* into v_wallet from public.wallets w join public.profiles p on p.id = w.user_id
   where lower(p.email) = lower(p_email) for update of w;
  if not found then
    raise exception 'User % tidak ditemukan. Daftarkan akun terlebih dahulu.', p_email;
  end if;
  update public.wallets set balance = balance + p_amount where id = v_wallet.id returning * into v_wallet;
  insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount,
                                   balance_after, description, payment_method, status)
  values (v_wallet.id, private.new_tx_code('TU'), 'topup', 'credit', p_amount, v_wallet.balance,
          p_description, 'Sistem Papay', 'success')
  returning * into v_tx;
  return private.tx_result(v_tx, v_wallet.balance, false);
end;
$$;

-- ---------------------------------------------------------------------------
-- Function privileges
-- ---------------------------------------------------------------------------
-- The private schema stays closed to API roles; SECURITY DEFINER functions
-- call its helpers with the owner's privileges.
revoke all on all functions in schema private from public, anon, authenticated;

revoke all on function public.topup_wallet(numeric, text, text, text)        from public, anon;
revoke all on function public.withdraw_wallet(numeric, text, text, text)     from public, anon;
revoke all on function public.transfer_funds(text, numeric, text, text)      from public, anon;
revoke all on function public.pay_qris(text, numeric, text)                  from public, anon;
revoke all on function public.find_recipient(text)                           from public, anon;
revoke all on function public.mark_all_notifications_read()                  from public, anon;

grant execute on function public.topup_wallet(numeric, text, text, text)     to authenticated;
grant execute on function public.withdraw_wallet(numeric, text, text, text)  to authenticated;
grant execute on function public.transfer_funds(text, numeric, text, text)   to authenticated;
grant execute on function public.pay_qris(text, numeric, text)               to authenticated;
grant execute on function public.find_recipient(text)                        to authenticated;
grant execute on function public.mark_all_notifications_read()               to authenticated;

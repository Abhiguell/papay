-- Tests for migration 0007: security_events, gateway ingest/sync, user RPCs
-- and the virtual ransom payment. Runs after 40_lab_gateway_tests.sql:
--   alice (1111…) admin | bob (2222…) user, no consent | carol (3333…) user, consented
\set ON_ERROR_STOP 1
\set QUIET 1

reset role;
select set_config('request.jwt.claims', '', false);
-- Give carol a known balance for the payment tests.
update public.wallets set balance = 0 where user_id = '33333333-3333-3333-3333-333333333333';
delete from public.transactions where wallet_id = (select id from public.wallets where user_id = '33333333-3333-3333-3333-333333333333');
select private.dev_credit_wallet('carol@papay.test', 100000, 'Saldo tes simulasi');

create function t.event(p_incident text, p_user text, p_type text default 'ransomware', p_amount int default 50000) returns jsonb
language sql as $$
  select jsonb_build_object(
    'incident_id', p_incident, 'user_id', p_user, 'simulation_type', p_type,
    'title', 'Ransomware Simulation', 'message', 'A ransomware attack was detected during a controlled simulation.',
    'severity', 'high', 'status', 'running',
    'details', jsonb_build_object('what_happened', 'Five synthetic documents marked encrypted.', 'why_alert', 'Mass change.',
                                  'red_flags', jsonb_build_array('Deadline', 'Pressure'), 'recommended_actions', jsonb_build_array('Do not pay')),
    'affected_items', case when p_type = 'ransomware' then jsonb_build_array(
        jsonb_build_object('position', 1, 'name', 'A.xlsx', 'kind', 'spreadsheet'),
        jsonb_build_object('position', 2, 'name', 'B.pdf', 'kind', 'pdf'),
        jsonb_build_object('position', 3, 'name', 'C.docx', 'kind', 'document'),
        jsonb_build_object('position', 4, 'name', 'D.jpg', 'kind', 'image'),
        jsonb_build_object('position', 5, 'name', 'E.txt', 'kind', 'text')) else '[]'::jsonb end,
    'ransom_amount', case when p_type = 'ransomware' then p_amount end);
$$;
grant execute on function t.event(text, text, text, int) to service_role;

-- ---------------------------------------------------------------------------
-- Browsers can neither write events nor call the gateway functions
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333"}', false);
select t.fails($$insert into public.security_events (incident_id, user_id, simulation_type, title, message, severity)
                 values ('SIM-2026-900', auth.uid(), 'phishing', 'x x x', 'x x x', 'low')$$, 'permission denied', 'user cannot insert events');
select t.fails($$select public.lab_ingest_security_event(t.event('SIM-2026-900', '33333333-3333-3333-3333-333333333333'))$$,
               'permission denied', 'user cannot call ingest');
select t.fails($$select public.lab_update_event_status('SIM-2026-900', auth.uid(), 'resolved')$$, 'permission denied', 'user cannot sync status');
reset role;

-- ---------------------------------------------------------------------------
-- Ingest (service_role)
-- ---------------------------------------------------------------------------
set role service_role;
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-001', '33333333-3333-3333-3333-333333333333')) ->> 'accepted')::boolean, 'event for carol accepted');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-001', '33333333-3333-3333-3333-333333333333')) ->> 'duplicate')::boolean, 'redelivery is idempotent');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-001', '22222222-2222-2222-2222-222222222222')) ->> 'reason') = 'incident_conflict',
            'incident cannot be reassigned to another user');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-002', '22222222-2222-2222-2222-222222222222', 'phishing')) ->> 'reason') = 'target_ineligible',
            'user without consent refused at delivery');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-003', '11111111-1111-1111-1111-111111111111', 'phishing')) ->> 'reason') = 'target_ineligible',
            'admin refused at delivery');
select t.ok((public.lab_ingest_security_event(t.event('BAD-1', '33333333-3333-3333-3333-333333333333')) ->> 'reason') = 'invalid_incident', 'bad incident id');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-004', 'not-a-uuid')) ->> 'reason') = 'invalid_user', 'bad user id');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-005', '33333333-3333-3333-3333-333333333333', 'ransomware', 5000000)) ->> 'reason') = 'invalid_ransom', 'ransom above limit');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-006', '33333333-3333-3333-3333-333333333333', 'phishing')) ->> 'accepted')::boolean, 'second event for carol');
reset role;

select t.ok((select count(*) from public.security_events) = 2, 'exactly two events stored');
select t.ok((select is_simulation and status = 'running' and payment_status = 'unpaid' and ransom_amount = 50000
               and jsonb_array_length(affected_items) = 5 from public.security_events where incident_id = 'SIM-2026-001'), 'ransomware event stored');
select t.ok((select bool_and(i ->> 'status' = 'encrypted_simulated') from public.security_events, jsonb_array_elements(affected_items) i
              where incident_id = 'SIM-2026-001'), 'items start encrypted (simulated)');
select t.ok((select count(*) from public.notifications where user_id = '33333333-3333-3333-3333-333333333333' and category = 'security'
              and title like 'SIMULASI:%') = 2, 'one security notification per event');
select t.fails($$insert into public.security_events (incident_id, user_id, simulation_type, title, message, severity, is_simulation)
                 values ('SIM-2026-901', '33333333-3333-3333-3333-333333333333', 'phishing', 'xxx', 'xxx', 'low', false)$$,
               'security_events_is_simulation_check', 'events are always simulations');

-- ---------------------------------------------------------------------------
-- RLS: owners only
-- ---------------------------------------------------------------------------
reset role;
-- Bob learns the real ID of Carol's event (e.g. from a screenshot) and tries to use it.
select id as carol_event from public.security_events where incident_id = 'SIM-2026-001' \gset
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select t.ok((select count(*) from public.security_events) = 0, 'bob sees no events of carol');
select t.ok((public.acknowledge_security_event(:'carol_event') -> 'error' ->> 'code') = 'forbidden', 'bob cannot acknowledge carol''s event');
select t.ok((public.mark_security_event_displayed(:'carol_event') -> 'error' ->> 'code') = 'forbidden', 'bob cannot mark carol''s event');
select t.ok((public.pay_simulation_ransom('SIM-2026-001', 'bob-pays-carol-1') -> 'error' ->> 'code') = 'forbidden', 'bob cannot pay carol''s incident');
select t.fails($$select public.pay_simulation_ransom('SIM-2026-999', 'bob-pays-none-1')$$, 'tidak ditemukan', 'unknown incident is just not found');
reset role;
select t.ok((select count(*) from public.security_attempts
              where user_id = '22222222-2222-2222-2222-222222222222' and email = 'bob@papay.test'
                and action in ('event.other_user_acknowledge', 'event.other_user_access', 'ransom.other_user_payment')) = 3,
            'all three attempts on carol''s incident logged with bob''s ID and email');
select t.ok(not exists (select 1 from public.security_attempts where details ->> 'incident_id' = 'SIM-2026-999'), 'typos are not logged as attacks');
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.ok((select count(*) from public.security_events) = 0, 'admin cannot read users'' events directly');
select t.ok((public.admin_overview() ->> 'security_incidents')::int = 2, 'admin overview counts incidents');
select t.ok((public.admin_overview() -> 'recent_security_events' -> 0 ->> 'incident_id') like 'SIM-2026-00%', 'admin overview lists recent events');

select set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333"}', false);
select t.ok((select count(*) from public.security_events) = 2, 'carol sees her two events');
select t.fails($$update public.security_events set acknowledged_at = now()$$, 'permission denied', 'no direct updates');
select t.fails($$delete from public.security_events$$, 'permission denied', 'no deletes');
select t.ok((public.mark_security_event_displayed((select id from public.security_events where incident_id = 'SIM-2026-006')) ->> 'displayed_at') is not null, 'mark displayed');
select t.ok((public.acknowledge_security_event((select id from public.security_events where incident_id = 'SIM-2026-006')) ->> 'acknowledged_at') is not null, 'acknowledge');
select t.ok((select acknowledged_at is not null and is_read from public.security_events where incident_id = 'SIM-2026-006'), 'acknowledgement persisted');

-- ---------------------------------------------------------------------------
-- Virtual ransom payment
-- ---------------------------------------------------------------------------
select t.fails($$select public.pay_simulation_ransom('SIM-2026-006', 'carol-pay-phish-1')$$, 'tidak memiliki tebusan', 'phishing has no ransom');
select t.fails($$select public.pay_simulation_ransom('SIM-2026-001', 'x')$$, 'Kunci transaksi', 'idempotency key validated');
select t.ok((public.pay_simulation_ransom('SIM-2026-001', 'carol-ransom-0001') ->> 'wallet_balance')::numeric = 50000, 'paid: balance 100000 -> 50000');
select t.ok((select description = 'Ransomware Simulation Payment' and status = 'completed_simulation' and incident_id = 'SIM-2026-001'
               and amount = 50000 and direction = 'debit' and transaction_type = 'payment'
              from public.transactions where idempotency_key = 'carol-ransom-0001'), 'recorded in the existing ledger');
select t.ok((public.pay_simulation_ransom('SIM-2026-001', 'carol-ransom-0001') ->> 'duplicate')::boolean, 'same key replays the original');
select t.ok((public.pay_simulation_ransom('SIM-2026-001', 'carol-ransom-0002') ->> 'duplicate')::boolean, 'new key for a paid incident returns the original');
select t.ok((select balance from public.wallets) = 50000, 'charged exactly once');
select t.ok((select count(*) from public.transactions where incident_id = 'SIM-2026-001') = 1, 'one payment per incident');
select t.ok((select payment_status = 'paid' and paid_at is not null and payment_transaction_id is not null
              from public.security_events where incident_id = 'SIM-2026-001'), 'incident marked paid');
select t.ok((select bool_and(i ->> 'status' = 'recovered' and i ->> 'recovered_by' = 'ransom_payment')
              from public.security_events, jsonb_array_elements(affected_items) i where incident_id = 'SIM-2026-001'), 'five documents recovered');
reset role;

-- Insufficient balance and finished incidents
set role service_role;
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-007', '33333333-3333-3333-3333-333333333333', 'ransomware', 80000)) ->> 'accepted')::boolean, 'expensive incident');
select t.ok((public.lab_ingest_security_event(t.event('SIM-2026-008', '33333333-3333-3333-3333-333333333333', 'ransomware', 10000)) ->> 'accepted')::boolean, 'cheap incident');
select t.ok((public.lab_update_event_status('SIM-2026-008', '33333333-3333-3333-3333-333333333333', 'resolved') ->> 'updated')::boolean, 'status sync');
select t.ok((public.lab_update_event_status('SIM-2026-008', '22222222-2222-2222-2222-222222222222', 'stopped') ->> 'reason') = 'incident_conflict', 'sync refuses another user');
select t.ok((public.lab_update_event_status('SIM-2026-008', '33333333-3333-3333-3333-333333333333', 'deleted') ->> 'reason') = 'invalid_status', 'sync validates status');
select t.ok(jsonb_array_length(public.lab_get_event_status(array['SIM-2026-001', 'SIM-2026-008'])) = 2, 'status read-back');
select t.ok((select e ->> 'payment_status' from jsonb_array_elements(public.lab_get_event_status(array['SIM-2026-001'])) e) = 'paid', 'lab can read payment status');
reset role;
select t.ok((select status = 'resolved' and jsonb_array_length(timeline) = 2 from public.security_events where incident_id = 'SIM-2026-008'), 'timeline appended');
select t.ok((select bool_and(i ->> 'recovered_by' = 'incident_response') from public.security_events, jsonb_array_elements(affected_items) i
              where incident_id = 'SIM-2026-008'), 'resolve recovers items without payment');

set role authenticated;
select set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333"}', false);
select t.fails($$select public.pay_simulation_ransom('SIM-2026-007', 'carol-ransom-0007')$$, 'Saldo tidak mencukupi', 'insufficient balance refused');
select t.fails($$select public.pay_simulation_ransom('SIM-2026-008', 'carol-ransom-0008')$$, 'sudah selesai', 'finished incident cannot be paid');
select t.ok((select balance from public.wallets) = 50000, 'failed attempts leave balance unchanged');
select t.ok((select payment_status from public.security_events where incident_id = 'SIM-2026-007') = 'unpaid', 'unpaid incident stays unpaid');
reset role;

-- Ledger still matches every wallet; constraint guards uniqueness
select t.ok(not exists (
  select 1 from public.wallets w
   where w.balance <> coalesce((select sum(case when direction = 'credit' then amount else -amount end)
                                  from public.transactions x where x.wallet_id = w.id), 0)
), 'ledger still matches balances');
select t.fails($$insert into public.transactions (wallet_id, transaction_code, transaction_type, direction, amount, balance_after,
                   description, payment_method, incident_id)
                 select wallet_id, 'DUPSIM1', 'payment', 'debit', 1, 0, 'x', 'x', 'SIM-2026-001' from public.transactions
                  where incident_id = 'SIM-2026-001'$$, 'transactions_one_payment_per_incident', 'unique index blocks a second payment');

\echo 'SECURITY EVENT TESTS PASSED'

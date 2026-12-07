-- Tests for migration 0009: attack log (real attacker visible to admins only).
-- Runs after 60_security_attempts_tests.sql. carol (3333…) owns SIM-2026-001/006/007/008,
-- alice (1111…) is an active admin, bob (2222…) is a normal user.
\set ON_ERROR_STOP 1
\set QUIET 1

reset role;
select set_config('request.jwt.claims', '', false);

-- ---------------------------------------------------------------------------
-- Only the gateway (service_role) can attach an attacker
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.fails($$select public.lab_record_attacker('SIM-2026-007', '33333333-3333-3333-3333-333333333333', auth.uid())$$,
               'permission denied', 'even an admin browser session cannot write the attacker');
reset role;

set role service_role;
select t.ok((public.lab_record_attacker('SIM-2026-007', '33333333-3333-3333-3333-333333333333', '11111111-1111-1111-1111-111111111111',
              '{"alias":"ATK-7F3A","ip":"203.0.113.42","device":"Windows 10","location":"Kota fiktif","email":"leak@example.com"}')
             ->> 'attacker_verified')::boolean, 'admin recorded as the attacker');
select t.ok(not (public.lab_record_attacker('SIM-2026-006', '33333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222',
              '{"alias":"ATK-0001"}') ->> 'attacker_verified')::boolean, 'a non-admin cannot be recorded as attacker (no spoofing)');
select t.ok((public.lab_record_attacker('SIM-2026-007', '22222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111')
             ->> 'reason') = 'incident_conflict', 'attacker cannot be attached via another user');
select t.ok((public.lab_record_attacker('SIM-2026-999', '33333333-3333-3333-3333-333333333333', '11111111-1111-1111-1111-111111111111')
             ->> 'reason') = 'not_found', 'unknown incident');
-- A later call cannot replace the recorded attacker.
select public.lab_record_attacker('SIM-2026-007', '33333333-3333-3333-3333-333333333333', null, '{"alias":"ATK-7F3A"}');
reset role;

select t.ok((select launched_by from public.security_event_attackers a join public.security_events e on e.id = a.event_id
              where e.incident_id = 'SIM-2026-007') = '11111111-1111-1111-1111-111111111111', 'recorded attacker kept');
select t.ok((select launched_by is null from public.security_event_attackers a join public.security_events e on e.id = a.event_id
              where e.incident_id = 'SIM-2026-006'), 'spoofed attacker not stored');
select t.ok((select attacker_indicators from public.security_events where incident_id = 'SIM-2026-007')
             = '{"alias":"ATK-7F3A","ip":"203.0.113.42","device":"Windows 10","location":"Kota fiktif","fictional":true}'::jsonb,
            'indicators sanitised: unknown keys dropped, marked fictional');

-- ---------------------------------------------------------------------------
-- The victim sees only the fictional trace
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333"}', false);
select t.ok((select attacker_indicators ->> 'alias' from public.security_events where incident_id = 'SIM-2026-007') = 'ATK-7F3A',
            'victim sees the fictional alias');
select t.ok(not exists (select 1 from public.security_events e where to_jsonb(e)::text like '%11111111-1111-1111-1111-111111111111%'
                          or to_jsonb(e)::text like '%alice@papay.test%'), 'no trace of the real attacker in the victim''s rows');
select t.fails($$select * from public.security_event_attackers$$, 'permission denied', 'victim cannot read the attacker table');
select t.ok((public.admin_attack_log() -> 'error' ->> 'code') = 'forbidden', 'victim cannot read the attack log');
reset role;
select t.ok(exists (select 1 from public.security_attempts where action = 'admin.function_denied'
                     and email = 'carol@papay.test' and details ->> 'function' = 'admin_attack_log'), 'the attempt was logged');

-- ---------------------------------------------------------------------------
-- Admins see the real attacker, the victim and the outcome
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.ok(jsonb_array_length(public.admin_attack_log()) = 4, 'one row per simulated attack');
select t.ok((select r ->> 'attacker_email' = 'alice@papay.test' and r ->> 'victim_email' = 'carol@papay.test'
                    and r ->> 'payment_status' = 'unpaid' and r -> 'attacker_indicators' ->> 'alias' = 'ATK-7F3A'
               from jsonb_array_elements(public.admin_attack_log()) r where r ->> 'incident_id' = 'SIM-2026-007'),
            'attack log names the real attacker, the victim, the outcome and the fictional alias');
select t.ok((select r ->> 'attacker_id' is null from jsonb_array_elements(public.admin_attack_log()) r where r ->> 'incident_id' = 'SIM-2026-006'),
            'unverified attacker shown as not recorded');
select t.ok((select r ->> 'payment_status' = 'paid' from jsonb_array_elements(public.admin_attack_log()) r where r ->> 'incident_id' = 'SIM-2026-001'),
            'paid ransom visible in the attack log');
select t.ok((select r ->> 'ended_at' is not null from jsonb_array_elements(public.admin_attack_log()) r where r ->> 'incident_id' = 'SIM-2026-008'),
            'end time taken from the timeline');
reset role;
select set_config('request.jwt.claims', '', false);

\echo 'ATTACK LOG TESTS PASSED'

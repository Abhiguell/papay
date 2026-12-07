-- Tests for migration 0008: the suspicious-attempt log.
-- Runs after 50_security_events_tests.sql: alice (1111…) admin, bob (2222…) user.
\set ON_ERROR_STOP 1
\set QUIET 1

reset role;
select set_config('request.jwt.claims', '', false);

-- ---------------------------------------------------------------------------
-- IP and browser come from the request headers (as Supabase provides them)
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select set_config('request.headers', '{"x-forwarded-for":"198.51.100.7, 10.0.0.1","user-agent":"Mozilla/5.0 (Windows NT 10.0) Chrome/140.0"}', false);
select public.admin_overview();
select set_config('request.headers', '{"cf-connecting-ip":"203.0.113.9","x-forwarded-for":"10.9.9.9","user-agent":"curl/8.4"}', false);
select public.admin_overview();
reset role;
select t.ok(exists (select 1 from public.security_attempts where ip = '198.51.100.7' and user_agent like 'Mozilla/5.0%'
                     and email = 'bob@papay.test'), 'first x-forwarded-for hop recorded with browser');
select t.ok(exists (select 1 from public.security_attempts where ip = '203.0.113.9' and user_agent = 'curl/8.4'),
            'cf-connecting-ip preferred when present');
select set_config('request.headers', '', false);

-- ---------------------------------------------------------------------------
-- Gateway entry point: service_role only, strict action names
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', false);
select t.fails($$select public.lab_record_attempt('gateway.forged_signature', '1.2.3.4')$$, 'permission denied', 'browser cannot write attempts');
reset role;
set role anon;
select t.fails($$select public.lab_record_attempt('gateway.forged_signature', '1.2.3.4')$$, 'permission denied', 'anon cannot write attempts');
reset role;

set role service_role;
select public.lab_record_attempt('gateway.forged_signature', '192.0.2.50', 'python-urllib/3.13', null, '{}'::jsonb);
select public.lab_record_attempt('gateway.forged_signature', '192.0.2.50', 'python-urllib/3.13', null, '{}'::jsonb);
select public.lab_record_attempt('gateway.forged_signature', '192.0.2.50', 'python-urllib/3.13', null, '{}'::jsonb);
select public.lab_record_attempt('lab.signin_not_admin', '192.0.2.60', null, '22222222-2222-2222-2222-222222222222', '{}'::jsonb);
select public.lab_record_attempt('admin.function_denied', '192.0.2.70');      -- not a gateway/lab action: ignored
select public.lab_record_attempt('gateway.DROP TABLE x', '192.0.2.71');       -- malformed: ignored
select public.lab_record_attempt('lab.signin_not_admin', '192.0.2.72', null, '99999999-9999-9999-9999-999999999999', '{}'::jsonb);
reset role;

select t.ok((select attempts from public.security_attempts where ip = '192.0.2.50' and action = 'gateway.forged_signature') = 3,
            'flood from one IP is one row with a counter');
select t.ok((select source = 'gateway' and user_id is null from public.security_attempts where ip = '192.0.2.50'), 'gateway attempts are anonymous');
select t.ok((select source = 'lab' and email = 'bob@papay.test' from public.security_attempts where ip = '192.0.2.60'),
            'non-admin lab sign-in logged with the Papay account');
select t.ok(not exists (select 1 from public.security_attempts where ip in ('192.0.2.70', '192.0.2.71')), 'only gateway/lab actions accepted');
select t.ok((select user_id is null from public.security_attempts where ip = '192.0.2.72'), 'unknown user IDs are not stored');

-- ---------------------------------------------------------------------------
-- Admin view and retention
-- ---------------------------------------------------------------------------
set role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111"}', false);
select t.ok(jsonb_array_length(public.admin_security_attempts()) >= 5, 'admin reads the attempt log');
select t.ok(not ((public.admin_security_attempts() -> 0) ? 'hour_bucket'), 'internal fields hidden');
select t.ok((public.admin_overview() ->> 'suspicious_attempts_24h')::int >= 10, 'overview counts attempts of the last 24 hours');
reset role;

update public.security_attempts set last_seen_at = now() - interval '91 days' where ip = '192.0.2.72';
set role service_role;
select public.lab_record_attempt('gateway.stale_request', '192.0.2.80');
reset role;
select t.ok(not exists (select 1 from public.security_attempts where ip = '192.0.2.72'), 'entries older than 90 days are purged');

\echo 'SECURITY ATTEMPT TESTS PASSED'

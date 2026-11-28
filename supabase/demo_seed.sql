-- Demo balances. Register the demo accounts first (app or Auth dashboard),
-- then run this in the Supabase SQL editor (it runs as the database owner).
select private.dev_credit_wallet('demo@papay.id', 250000, 'Saldo awal demo');
select private.dev_credit_wallet('rina@papay.id', 100000, 'Saldo awal demo');

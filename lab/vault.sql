-- The logins the lab's Vault works with, on the one server it is connected to. Safe to run again.
-- shop_reading may read the shop. vault_admin is what Vault signs in as to make and drop users,
-- vault_static is the user whose password Vault keeps, and vault_kv is the one written down as a secret.
\set ON_ERROR_STOP on
select format('create role %I %s', name, how)
from (values ('shop_reading', 'nologin'), ('vault_admin', 'login createrole password ''lab-only'''),
             ('vault_static', 'login password ''lab-only'''), ('vault_kv', 'login password ''lab-only-kv''')) as wanted(name, how)
where not exists (select 1 from pg_roles where rolname = name) \gexec
-- So that it may make users who make databases, for the role shop-maker.
alter role vault_admin createdb;
grant usage on schema public to shop_reading;
grant select on all tables in schema public to shop_reading;
grant shop_reading to vault_admin with admin option;
grant vault_static to vault_admin with admin option;
grant shop_reading to vault_static, vault_kv;

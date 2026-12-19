-- The language an account last chose for the interface, kept with the account, so that it follows the person
-- from one browser to the next (decided 19/12/2026).
--
-- **Null means the account never chose**, and then the installation's `default_language` setting decides. Not
-- filled in here on purpose: a value written per row would freeze today's default into every account, and an
-- administrator who later changed the default would find it applied to nobody.
--
-- A preference of the interface, never a right: no route reads it to decide what it answers.
alter table t_user add column interface_language varchar(8);

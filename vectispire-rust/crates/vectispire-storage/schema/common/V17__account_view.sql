-- The view an account reads the interface in — simplified or everything — kept with the account, so that it
-- follows the person from one browser to the next (decided 18/12/2026).
--
-- **Null means the account never chose**, and then its role decides: a plain account and a developer open on
-- the simplified view, every other role on everything (`ViewMode::of`). Not filled in here on purpose: a
-- default written per row would freeze today's role into the account, and an administrator who later made a
-- plain account a CISO would leave it on a simplified view it never asked for.
--
-- A preference of the interface, never a right: no route reads it to decide what it answers.
alter table t_user add column view_mode varchar(16);

-- MySQL's `V16` brings its schema to this one: the character set of five tables, sixteen `text` columns
-- bounded at 65 535 bytes, six instants kept to the second, a branch compared without its case. PostgreSQL already holds all of it, so there
-- is nothing to change here. The file exists so that a schema version means the same thing on both
-- engines: a history at 16 on one and 15 on the other would read as an upgrade one of them missed.
select 1;

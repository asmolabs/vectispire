-- Rust's first migration: facts about the schema's own history that the product reads.
--
-- The first is the day reopenings began to be recorded (Java's V68). The Java control plane read it
-- from Flyway's history, `installed_on` of version 68; a Rust database has no Flyway history. So a
-- fresh installation dates it at its own creation — every reopening has been recorded since — and
-- `vectispire migrate` replaces the date with V68's from the Java database it converts.
create table t_schema_milestone (
    name varchar(64) not null primary key,
    reached_at ${ts} not null
);

insert into t_schema_milestone (name, reached_at) values ('reopenings_recorded', ${now});

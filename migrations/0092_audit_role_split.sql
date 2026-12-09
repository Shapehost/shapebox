-- Database role split for the audit log (SEC-07 slice S2, design question
-- Q12, owner decision K8 of 2026-12-05; docs/design/audit-log.md §3.5).
--
-- The audit triggers of migration 0078 refuse UPDATE, DELETE and TRUNCATE,
-- but the role that owns a table can disable its triggers, and a superuser
-- can switch them off for its session. While the control plane logs in as
-- the owner, the triggers therefore stop only application bugs. With the
-- split, a separate owner (migration) role owns every table, trigger and
-- function and applies the migrations (`shapebox db migrate`), and the control
-- plane logs in as a runtime role that may only append audit events and
-- advance the chain head.
--
-- Role names differ per installation, so this migration grants nothing to
-- a named role. The runtime role's privileges are reconciled after every
-- migration run, in the same transaction, by migrations.ApplyForRuntime
-- (migrations/runtime_role.go): every table and view the ordinary DML the
-- control plane uses today; audit_events SELECT and INSERT only;
-- audit_chain_head SELECT and UPDATE only (its trigger lets the head move
-- only forward); schema_migrations and release_security_floor SELECT only;
-- no TRUNCATE, REFERENCES or TRIGGER on any table and no CREATE on the
-- schema. A restore (pg_restore --no-privileges) drops every grant, and the
-- next `shapebox db migrate` writes them again.
--
-- What this migration does: no role but the owner may hold a privilege on
-- the audit tables through PUBLIC. PostgreSQL grants PUBLIC nothing on a new
-- table, so on a database created by this release's migrations both
-- statements change nothing; they remove a PUBLIC grant an operator may
-- have added by hand. It changes no row.
--
-- It also pins the search_path of the three audit trigger functions to the
-- migration's own (the selected schema, then pg_temp). They name
-- audit_events unqualified and run as the caller; with the caller's
-- search_path, a temporary table named audit_events, which any role with
-- TEMP on the database may create, is searched first and would answer the
-- link and head checks for the real table.

REVOKE ALL ON TABLE audit_events FROM PUBLIC;
REVOKE ALL ON TABLE audit_chain_head FROM PUBLIC;
ALTER FUNCTION refuse_audit_change() SET search_path FROM CURRENT;
ALTER FUNCTION check_audit_event_link() SET search_path FROM CURRENT;
ALTER FUNCTION check_audit_chain_head() SET search_path FROM CURRENT;

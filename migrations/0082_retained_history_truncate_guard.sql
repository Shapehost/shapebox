-- Retained history refuses TRUNCATE (register SEC-83). Each table below has a
-- row-level BEFORE UPDATE OR DELETE trigger that refuses DELETE, because its
-- rows are retained authority or history. TRUNCATE fires no row trigger, so
-- until now a TRUNCATE (or TRUNCATE ... CASCADE of a referenced table) by a
-- role allowed to truncate removed that history silently. A statement-level
-- BEFORE TRUNCATE trigger now refuses it, as 0069, 0070, 0071 and 0078
-- already do for their tables. No row, column, constraint or existing trigger
-- changes. migrations/truncate_guard_integration_test.go keeps the list
-- complete.
--
-- The 0070 publication fence refuses DELETE of a dispatch or cancellation
-- receipt only once the publication's journal record is retired. Nothing
-- references those receipts from the retirement, so a TRUNCATE of
-- snapshot_publication_cancellations, or of snapshot_publication_dispatch
-- with CASCADE, removed retired receipts that DELETE refuses. No product path
-- deletes or truncates either table, so both now refuse every TRUNCATE; their
-- DELETE fence is unchanged.
--
-- The tables' owner (the control plane role) and a superuser can still
-- disable these triggers, as for every guard here (SEC-07 Q12 role split).
CREATE FUNCTION refuse_retained_history_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION '% history is retained and cannot be truncated', TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='retained_history_truncate';
END $$;

DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY[
  -- 0048/0049 checkpoint resume and disposal
  'checkpoint_resume_attempts','checkpoint_resume_retirements','checkpoint_resume_retirement_executions',
  'checkpoint_resume_disposal_executions','checkpoint_resume_disposals','checkpoint_resume_copy_releases',
  -- 0050/0051/0068 checkpoint transition
  'checkpoint_transition_policies','checkpoint_transition_policy_revocations','checkpoint_transition_preparations',
  'checkpoint_transition_preparation_acceptances','checkpoint_transition_attempts','checkpoint_transition_lifecycle',
  'checkpoint_transition_execution_grants','checkpoint_transition_owner_observations','checkpoint_transition_cancellations',
  -- 0052-0057 ordinary resume recovery, disposal, repair and cleanup
  'checkpoint_ordinary_resume_recoveries','checkpoint_ordinary_recovery_grants','checkpoint_ordinary_resume_disposals',
  'checkpoint_ordinary_disposal_grants','checkpoint_ordinary_recovery_repairs','checkpoint_ordinary_repair_grants',
  'checkpoint_ordinary_disposal_repairs','checkpoint_ordinary_resume_cleanups','checkpoint_ordinary_cleanup_grants',
  'checkpoint_ordinary_cleanup_repairs',
  -- 0063 reboot storage collection
  'machine_reboot_collections','machine_reboot_collection_repairs','machine_reboot_collection_grants',
  'machine_reboot_collection_copy_releases',
  -- 0079 node CA rotation
  'node_ca_rotation','node_ca_retired',
  -- 0070 retired publication receipts
  'snapshot_publication_dispatch','snapshot_publication_cancellations']
 LOOP
  EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION refuse_retained_history_truncate()', t||'_no_truncate', t);
 END LOOP;
END $$;

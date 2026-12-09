-- task_scope.source gains 'auto-linked': the source value written by the server
-- when it auto-approves a discovered vhost that is LINKED to the single pinned
-- target host (ApproveLinkedScope, db/task_scope.go — committed f5a23f5a but the
-- CHECK constraint still allowed only auto/agent/manual, so every auto-approve
-- INSERT failed with SQLSTATE 23514 and fell back to the manual path). The live
-- Azure DB was hot-ALTERed 2026-12-09; this migration makes fresh deploys match.
-- Idempotent (DROP IF EXISTS first) so it is safe on a DB already hot-fixed.
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_source_check
    CHECK (source IN ('auto', 'agent', 'manual', 'auto-linked'));

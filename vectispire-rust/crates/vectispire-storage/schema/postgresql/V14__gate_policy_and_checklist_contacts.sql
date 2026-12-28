-- H-7: enforce one active gate policy per scope (`NULL` when inactive, `true` when active) and
-- unique version numbers per scope.
update t_gate_policy set is_active = null where is_active = false;
update t_gate_policy a
   set is_active = null
 where is_active = true
   and exists (
     select 1 from t_gate_policy b
      where b.target_kind = a.target_kind
        and b.target_id = a.target_id
        and b.is_active = true
        and b.id > a.id
   );
alter table t_gate_policy add constraint uq_gate_policy_version unique (target_kind, target_id, version);
alter table t_gate_policy add constraint uq_gate_policy_active unique (target_kind, target_id, is_active);

-- H-4 (ADR 0051 §2): checklist contacts are scoped per project and template.
alter table t_checklist_contact add column template_id bigint;
update t_checklist_contact cc
   set template_id = c.template_id
  from (select project_id, max(template_id) as template_id from t_checklist group by project_id) c
 where c.project_id = cc.project_id and cc.template_id is null;
alter table t_checklist_contact drop constraint uq_checklist_contact;
alter table t_checklist_contact add constraint uq_checklist_contact unique (project_id, template_id, profile);

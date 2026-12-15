-- H-7: enforce one active gate policy per scope (`NULL` when inactive, `true` when active) and
-- unique version numbers per scope.
update t_gate_policy set is_active = null where is_active = false;
update t_gate_policy a
  join (
    select target_kind, target_id, max(id) as keep_id
      from t_gate_policy
     where is_active = true
     group by target_kind, target_id
    having count(*) > 1
  ) d
    on a.target_kind = d.target_kind
   and a.target_id = d.target_id
   and a.is_active = true
   and a.id <> d.keep_id
   set a.is_active = null;
alter table t_gate_policy add unique key uq_gate_policy_version (target_kind, target_id, version);
alter table t_gate_policy add unique key uq_gate_policy_active (target_kind, target_id, is_active);

-- H-4 (ADR 0051 §2): checklist contacts are scoped per project and template.
alter table t_checklist_contact add column template_id bigint;
update t_checklist_contact cc
  join (select project_id, max(template_id) as template_id from t_checklist group by project_id) c
    on c.project_id = cc.project_id
   set cc.template_id = c.template_id
 where cc.template_id is null;
alter table t_checklist_contact drop index uq_checklist_contact;
alter table t_checklist_contact add unique key uq_checklist_contact (project_id, template_id, profile);

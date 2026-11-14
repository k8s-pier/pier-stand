# Проверки обеих моделей прав: opa test policies/
package pier.models_test

import data.pier.model_a
import data.pier.model_b

request(roles, groups, action, tenant) := {
	"subject": {"type": "user", "id": "u", "properties": {"groups": groups, "roles": roles}},
	"action": {"name": action},
	"resource": {"type": "cluster", "id": "new", "properties": {"tenant": tenant}},
	"context": {"request_id": "r"},
}

alice := request(["developer"], ["team-a"], "cluster.create", "team-a")

bob := request(["lead"], ["team-a"], "cluster.create", "team-a")

yes := {"decision": true}

no := {"decision": false}

# --- Главное отличие моделей ---

test_model_a_developer_creates_cluster if {
	model_a.evaluation == yes with input as alice
}

test_model_b_developer_cannot_create_cluster if {
	model_b.evaluation == no with input as alice
}

test_lead_creates_cluster_in_both_models if {
	model_a.evaluation == yes with input as bob
	model_b.evaluation == yes with input as bob
}

test_model_b_developer_still_uses_clusters if {
	model_b.evaluation == yes with input as request(["developer"], ["team-a"], "cluster.access", "team-a")
	model_b.evaluation == yes with input as request(["developer"], ["team-a"], "cluster.wake", "team-a")
	model_b.evaluation == no with input as request(["developer"], ["team-a"], "cluster.scale", "team-a")
}

# --- Границы тенанта ---

test_other_tenant_is_denied if {
	model_a.evaluation == no with input as request(["developer"], ["team-a"], "cluster.create", "team-b")
	model_a.evaluation == no with input as request(["lead"], ["team-a"], "cluster.read", "team-b")
	model_b.evaluation == no with input as request(["lead"], ["team-a"], "cluster.delete", "team-b")
}

test_group_without_role_is_denied if {
	model_a.evaluation == no with input as request([], ["team-a"], "cluster.read", "team-a")
}

test_role_without_group_is_denied if {
	model_a.evaluation == no with input as request(["lead"], [], "cluster.create", "team-a")
}

# --- Разделение обязанностей ---

test_developer_cannot_delete_or_schedule if {
	model_a.evaluation == no with input as request(["developer"], ["team-a"], "cluster.delete", "team-a")
	model_a.evaluation == no with input as request(["developer"], ["team-a"], "cluster.schedule", "team-a")
	model_a.evaluation == no with input as request(["developer"], ["team-a"], "backup.restore", "team-a")
}

test_team_cannot_set_its_own_quota if {
	model_a.evaluation == no with input as request(["lead"], ["team-a"], "quota.set", "team-a")
	model_a.evaluation == yes with input as request(["lead"], ["team-a"], "quota.read", "team-a")
}

test_platform_admin_sets_quota_but_does_not_touch_clusters if {
	model_a.evaluation == yes with input as request(["platform-admin"], [], "quota.set", "team-a")
	model_a.evaluation == yes with input as request(["platform-admin"], [], "cluster.read", "team-a")
	model_a.evaluation == no with input as request(["platform-admin"], [], "cluster.create", "team-a")
	model_a.evaluation == no with input as request(["platform-admin"], [], "cluster.access", "team-a")
}

# --- Шаблоны: у ресурса нет тенанта ---

template_request(roles, groups, action) := {
	"subject": {"type": "user", "id": "u", "properties": {"groups": groups, "roles": roles}},
	"action": {"name": action},
	"resource": {"type": "template", "id": "*", "properties": {}},
}

test_templates if {
	model_a.evaluation == yes with input as template_request(["developer"], ["team-a"], "template.read")
	model_b.evaluation == yes with input as template_request(["developer"], ["team-b"], "template.read")
	model_a.evaluation == no with input as template_request(["developer"], ["team-a"], "template.manage")
	model_a.evaluation == yes with input as template_request(["platform-admin"], [], "template.manage")
	model_a.evaluation == no with input as template_request([], [], "template.read")
}

# --- Отказ по умолчанию ---

test_unknown_action_is_denied if {
	model_a.evaluation == no with input as request(["lead"], ["team-a"], "cluster.destroy_everything", "team-a")
}

test_empty_and_malformed_input_is_denied if {
	model_a.evaluation == no with input as {}
	model_b.evaluation == no with input as {"subject": "alice", "action": 1}
}

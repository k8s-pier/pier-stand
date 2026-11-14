# Общая часть двух моделей прав.
#
# Вход политики это запрос решения сервиса целиком (формат на основе OpenID AuthZEN):
# subject.properties.groups и roles взяты сервисом из проверенного токена,
# resource.properties.tenant это тенант, в границах которого выполняется действие.
package pier.common

roles := object.get(input, ["subject", "properties", "roles"], [])

groups := object.get(input, ["subject", "properties", "groups"], [])

action := object.get(input, ["action", "name"], "")

tenant := object.get(input, ["resource", "properties", "tenant"], null)

has_role(role) if role in roles

# Тенант на стенде это группа Keycloak: пользователь действует только в своих группах.
member_of_tenant if {
	tenant != null
	tenant in groups
}

# Администратор платформы выдаёт квоты и ведёт шаблоны, в команды не входит.
platform_admin if has_role("platform-admin")

platform_admin_actions := {
	"quota.read", "quota.set",
	"template.read", "template.manage",
	"tenant.manage",
	"cluster.list", "cluster.read",
	"audit.read", "cost.read",
}

# Шаблоны общие для всех тенантов, их видит любой участник какой-либо команды.
template_reader if {
	action == "template.read"
	count(groups) > 0
}

# Что может любой участник команды в обеих моделях: смотреть.
read_actions := {
	"cluster.list", "cluster.read",
	"backup.read", "quota.read", "cost.read",
}

# Полный набор действий над кластерами и копиями команды.
manage_actions := {
	"cluster.create", "cluster.scale", "cluster.upgrade",
	"cluster.sleep", "cluster.wake", "cluster.schedule",
	"cluster.delete", "cluster.access", "cluster.restore",
	"backup.configure", "backup.create", "backup.delete", "backup.restore",
	"audit.read",
}

# Разрешения, одинаковые в обеих моделях.
allow if {
	platform_admin
	action in platform_admin_actions
}

allow if template_reader

allow if {
	member_of_tenant
	some role in {"developer", "lead"}
	has_role(role)
	action in read_actions
}

# Руководитель проекта управляет кластерами своей команды в обеих моделях.
allow if {
	member_of_tenant
	has_role("lead")
	action in manage_actions
}

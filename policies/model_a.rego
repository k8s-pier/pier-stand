# Модель А: кластеры создаёт любой разработчик команды.
#
# Адрес для сервиса: POST /v0/data/pier/model_a/evaluation
package pier.model_a

import data.pier.common

default evaluation := {"decision": false}

evaluation := {"decision": true} if allow

allow if common.allow

# Разработчик сам заказывает кластер, меняет его размер, усыпляет, будит и получает
# доступ. Удаление, срок жизни и восстановление остаются за руководителем проекта.
developer_actions := {
	"cluster.create", "cluster.scale",
	"cluster.sleep", "cluster.wake",
	"cluster.access",
	"backup.create",
}

allow if {
	common.member_of_tenant
	common.has_role("developer")
	common.action in developer_actions
}

# Модель Б: кластеры создаёт только руководитель проекта.
#
# Адрес для сервиса: POST /v0/data/pier/model_b/evaluation
package pier.model_b

import data.pier.common

default evaluation := {"decision": false}

evaluation := {"decision": true} if allow

allow if common.allow

# Разработчик пользуется кластерами команды, но не заказывает и не меняет их:
# он может разбудить спящий кластер и получить к нему доступ.
developer_actions := {
	"cluster.wake",
	"cluster.access",
}

allow if {
	common.member_of_tenant
	common.has_role("developer")
	common.action in developer_actions
}

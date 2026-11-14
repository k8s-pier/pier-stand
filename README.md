# pier-stand

Демонстрационная платформа разработки для сервиса [Pier](https://github.com/k8s-pier/pier): поставщик удостоверений Keycloak и точка принятия решений OPA с двумя моделями прав.

Стенд играет роль платформы и знает о сервисе только через контракт: выдаёт токены, публикует ключи, отвечает на запрос решения о правах. Кода сервиса здесь нет. Это показывает, что подключить сервис может любая платформа, которая выполняет контракт.

## Запуск

Нужны Docker и [uv](https://docs.astral.sh/uv/) (для скрипта проверки).

```sh
docker compose up -d            # Keycloak на :8080, OPA на :8181
uv run scripts/check.py         # токен, ключи, решения о правах
```

Вместе с сервисом Pier, собранным из соседней папки `../pier` (другой путь задаётся переменной `PIER_SRC`):

```sh
docker compose --profile pier up -d --build
uv run scripts/check.py --pier --model a
```

Остановка: `docker compose --profile pier down -v`.

## Смена модели прав

Модель выбирается адресом правила OPA, который сервис получает в настройке `PIER_AUTHZ__PDP_URL`. Код и база сервиса при смене модели не меняются.

```sh
PIER_MODEL=model_b docker compose --profile pier up -d
uv run scripts/check.py --pier --model b
```

| Действие | Модель А | Модель Б |
|---|---|---|
| Создать кластер | разработчик и руководитель команды | только руководитель |
| Изменить размер, усыпить | разработчик и руководитель | только руководитель |
| Разбудить, получить kubeconfig | разработчик и руководитель | разработчик и руководитель |
| Удалить, задать срок жизни, восстановить | только руководитель | только руководитель |
| Смотреть кластеры, квоту, стоимость | участники команды | участники команды |
| Выдать квоту, вести шаблоны | администратор платформы | администратор платформы |

Общее для обеих моделей: пользователь действует только в своих командах, всё не разрешённое явно запрещено.

## Что на стенде

**Keycloak**, realm `demo` (`keycloak/demo-realm.json`), консоль <http://localhost:8080> (`admin` / `admin`):

| Пользователь | Пароль | Роль | Команда |
|---|---|---|---|
| `alice` | `alice` | `developer` | `team-a` |
| `bob` | `bob` | `lead` | `team-a` |
| `carol` | `carol` | `developer` | `team-b` |
| `admin` | `admin` | `platform-admin` | нет |

| Клиент | Назначение |
|---|---|
| `pier-ui` | веб-интерфейс: публичный клиент, вход с перенаправлением и PKCE |
| `pier-cli` | токен пользователя по паролю без браузера, только для стенда |
| `pier-platform` | служебная учётная запись платформы (секрет `pier-platform-secret`) |

Тенант на стенде это группа Keycloak. Область `pier` добавляет в токен то, что требует контракт: получателя `pier` (`aud`), группы (`groups`, без ведущей косой черты), роли (`roles`), идентификатор пользователя (`sub`). Срок жизни токена доступа 5 минут: политики доверяют группам и ролям из запроса, поэтому отзыв прав действует не позже истечения токена.

**OPA** (`policies/`): `common.rego` (общие правила), `model_a.rego`, `model_b.rego`, проверки в `models_test.rego`. Сервис обращается к правилу `evaluation` через интерфейс OPA `/v0/data/...`: тело запроса целиком становится входом политики, результат правила возвращается как есть. Поэтому переводчик между сервисом и OPA не нужен.

Токен и запрос решения вручную:

```sh
TOKEN=$(curl -s http://localhost:8080/realms/demo/protocol/openid-connect/token \
  -d grant_type=password -d client_id=pier-cli -d username=alice -d password=alice \
  | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

curl -s http://localhost:8181/v0/data/pier/model_b/evaluation -d '{
  "subject": {"type": "user", "id": "alice", "properties": {"groups": ["team-a"], "roles": ["developer"]}},
  "action": {"name": "cluster.create"},
  "resource": {"type": "cluster", "id": "new", "properties": {"tenant": "team-a"}}
}'
```

## Изменение политик

OPA следит за папкой `policies/` и подхватывает изменения без перезапуска.

```sh
docker run --rm -v "$PWD/policies:/policies:ro" openpolicyagent/opa:1.4.2 test /policies -v
docker run --rm -v "$PWD/policies:/policies:ro" openpolicyagent/opa:1.4.2 fmt --fail --diff /policies
```

## Ограничения

Стенд предназначен для демонстрации и разработки. Пароли и секреты заданы в открытом виде, Keycloak работает в режиме разработки без TLS и без постоянного хранилища: после пересоздания контейнера realm импортируется заново.

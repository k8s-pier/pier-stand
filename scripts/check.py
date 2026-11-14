# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.27", "pyjwt[crypto]>=2.10"]
# ///
"""Проверка стенда: токен, ключи, решения о правах и, по желанию, сервис Pier.

    uv run scripts/check.py                    платформа: Keycloak и OPA
    uv run scripts/check.py --pier --model a   и сервис Pier с моделью прав А
    uv run scripts/check.py --pier --model b   то же с моделью Б

Проверяется контракт с платформой: токен проверяется по JWKS и содержит нужные поля,
точка принятия решений отвечает на запрос сервиса без переводчика, две модели прав
дают разные ответы на один и тот же запрос.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from typing import Any

import httpx
import jwt

KEYCLOAK = "http://localhost:8080"
OPA = "http://localhost:8181"
PIER = "http://localhost:8000"
REALM = f"{KEYCLOAK}/realms/demo"
TOKEN_URL = f"{REALM}/protocol/openid-connect/token"
JWKS_URL = f"{REALM}/protocol/openid-connect/certs"

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'ok' if ok else 'ОШИБКА'}] {name}{' — ' + detail if detail and not ok else ''}")
    if not ok:
        failures.append(name)


def user_token(username: str) -> str:
    response = httpx.post(
        TOKEN_URL,
        data={
            "grant_type": "password",
            "client_id": "pier-cli",
            "username": username,
            "password": username,
        },
    )
    response.raise_for_status()
    return str(response.json()["access_token"])


def service_token() -> str:
    response = httpx.post(
        TOKEN_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": "pier-platform",
            "client_secret": "pier-platform-secret",
        },
    )
    response.raise_for_status()
    return str(response.json()["access_token"])


def verify(token: str) -> dict[str, Any]:
    """Проверить токен так же, как это делает сервис: подпись по JWKS, издатель, получатель."""
    key = jwt.PyJWKClient(JWKS_URL).get_signing_key_from_jwt(token).key
    claims: dict[str, Any] = jwt.decode(
        token, key, algorithms=["RS256"], issuer=REALM, audience="pier"
    )
    return claims


def decision(model: str, roles: list[str], groups: list[str], action: str, tenant: str) -> bool:
    """Запрос решения в том виде, в каком его отправляет сервис."""
    response = httpx.post(
        f"{OPA}/v0/data/pier/model_{model}/evaluation",
        json={
            "subject": {"type": "user", "id": "u", "properties": {"groups": groups, "roles": roles}},
            "action": {"name": action},
            "resource": {"type": "cluster", "id": "new", "properties": {"tenant": tenant}},
            "context": {"request_id": str(uuid.uuid4())},
        },
    )
    return response.status_code == 200 and response.json() == {"decision": True}


def check_tokens() -> None:
    print("Токены (Keycloak)")
    alice = verify(user_token("alice"))
    check("токен проверяется по JWKS, издатель и получатель верны", True)
    check("идентификатор пользователя", bool(alice.get("sub")), str(alice))
    check("группы в поле groups без косой черты", alice.get("groups") == ["team-a"], str(alice))
    check("роли в поле roles", "developer" in alice.get("roles", []), str(alice))
    lifetime = alice["exp"] - alice["iat"]
    check("срок жизни токена не больше 5 минут", lifetime <= 300, f"{lifetime} с")
    bob = verify(user_token("bob"))
    check("руководитель проекта", "lead" in bob.get("roles", []), str(bob))
    service = verify(service_token())
    check("служебная учётная запись", "platform-admin" in service.get("roles", []), str(service))


def check_decisions() -> None:
    print("Решения о правах (OPA)")
    dev, lead = (["developer"], ["team-a"]), (["lead"], ["team-a"])
    check("модель А: разработчик создаёт кластер", decision("a", *dev, "cluster.create", "team-a"))
    check(
        "модель Б: разработчик не создаёт кластер",
        not decision("b", *dev, "cluster.create", "team-a"),
    )
    check("модель Б: руководитель создаёт кластер", decision("b", *lead, "cluster.create", "team-a"))
    check("чужой тенант: отказ", not decision("a", *lead, "cluster.read", "team-b"))
    check("неизвестное действие: отказ", not decision("a", *lead, "cluster.unknown", "team-a"))
    empty = httpx.post(f"{OPA}/v0/data/pier/model_a/evaluation", json={})
    check("пустой запрос: отказ", empty.json() == {"decision": False}, empty.text)


def check_pier(model: str) -> None:
    print(f"Сервис Pier с моделью прав {model.upper()}")

    def api(username: str | None = None) -> httpx.Client:
        token = user_token(username) if username else service_token()
        return httpx.Client(base_url=PIER, headers={"Authorization": f"Bearer {token}"}, timeout=10)

    platform, alice, bob, carol = api(), api("alice"), api("bob"), api("carol")
    suffix = uuid.uuid4().hex[:6]

    me = alice.get("/api/v1/me")
    check("сервис принимает токен Keycloak", me.status_code == 200, me.text)
    check("тенанты пользователя из токена", me.json().get("tenants") == ["team-a"], me.text)
    check("без токена 401", httpx.get(f"{PIER}/api/v1/me").status_code == 401)

    template = platform.post(
        "/api/v1/templates",
        json={
            "name": f"stand-{suffix}",
            "provider": "fake",
            "k8s_version": "1.31",
            "defaults": {
                "control_plane": {"count": 1, "flavor": "2vcpu-4gb", "disk_gb": 50},
                "node_pools": [{"name": "default", "flavor": "2vcpu-4gb", "disk_gb": 50, "count": 2}],
                "zone": "zone-a",
            },
        },
    )
    check("администратор платформы создаёт шаблон", template.status_code == 201, template.text)
    quota = {"vcpu": 64, "ram_gb": 128, "disk_gb": 2000, "load_balancers": 8, "public_ips": 8, "clusters": 8}
    check(
        "администратор платформы выдаёт квоту",
        platform.put("/api/v1/tenants/team-a/quota", json={"limit": quota}).status_code == 200,
    )
    check(
        "команда не может выдать квоту себе",
        bob.put("/api/v1/tenants/team-a/quota", json={"limit": quota}).status_code == 403,
    )
    check("разработчик видит шаблоны", alice.get("/api/v1/templates").status_code == 200)

    body = {"name": f"stand-{suffix}", "template_id": template.json().get("id")}
    by_alice = alice.post("/api/v1/tenants/team-a/clusters", json=body)
    if model == "a":
        check("модель А: разработчик создаёт кластер", by_alice.status_code == 202, by_alice.text)
        cluster = by_alice.json()
    else:
        check("модель Б: разработчику отказано", by_alice.status_code == 403, by_alice.text)
        by_bob = bob.post("/api/v1/tenants/team-a/clusters", json=body)
        check("модель Б: руководитель создаёт кластер", by_bob.status_code == 202, by_bob.text)
        cluster = by_bob.json()

    path = f"/api/v1/tenants/team-a/clusters/{cluster.get('id')}"
    phase = ""
    for _ in range(60):
        phase = alice.get(path).json().get("phase", "")
        if phase == "ready":
            break
        time.sleep(1)
    check("кластер дошёл до готовности", phase == "ready", phase)
    check("чужая команда не видит кластер", carol.get(path).status_code == 403)
    check(
        "чужая команда не видит список",
        carol.get("/api/v1/tenants/team-a/clusters").status_code == 403,
    )
    check("разработчик не может удалить кластер", alice.delete(path).status_code == 403)
    check("разработчик получает kubeconfig", alice.post(f"{path}/kubeconfig").status_code == 200)
    check("руководитель удаляет кластер", bob.delete(path).status_code == 202)
    audit = bob.get("/api/v1/tenants/team-a/audit").json().get("items", [])
    denied = [a for a in audit if a["decision"] == "deny"]
    check("отказы записаны в журнал", len(denied) >= 2, str(len(denied)))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pier", action="store_true", help="проверить и сервис Pier")
    parser.add_argument("--model", choices=["a", "b"], default="a", help="модель прав сервиса")
    args = parser.parse_args()

    check_tokens()
    check_decisions()
    if args.pier:
        check_pier(args.model)

    if failures:
        print(f"\nНе прошло проверок: {len(failures)}")
        sys.exit(1)
    print("\nВсе проверки пройдены")


if __name__ == "__main__":
    main()

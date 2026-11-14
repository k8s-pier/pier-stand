# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.27", "pyjwt[crypto]>=2.10"]
# ///
"""Проверка стенда: токен, ключи, решения о правах, приёмник событий и, по желанию, сервис Pier.

    uv run scripts/check.py                    платформа: Keycloak и OPA
    uv run scripts/check.py --pier --model a   и сервис Pier с моделью прав А
    uv run scripts/check.py --pier --model b   то же с моделью Б

Проверяется контракт с платформой: токен проверяется по JWKS и содержит нужные поля,
точка принятия решений отвечает на запрос сервиса без переводчика, две модели прав
дают разные ответы на один и тот же запрос.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time
import uuid
from typing import Any

import httpx
import jwt

KEYCLOAK = "http://localhost:8080"
OPA = "http://localhost:8181"
PIER = "http://localhost:8000"
EVENTS = "http://localhost:8090"
WEBHOOK_SECRET = "whsec_cGllci1zdGFuZC13ZWJob29rLXNlY3JldC0wMDAx"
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


def signed_event(event_type: str, *, sent_at: int | None = None) -> tuple[dict[str, str], bytes]:
    """Событие в том виде, в каком его отправляет сервис: тело и заголовки с подписью."""
    message_id = str(uuid.uuid4())
    timestamp = str(sent_at if sent_at is not None else int(time.time()))
    body = json.dumps(
        {"id": message_id, "type": event_type, "tenant": "team-a", "data": {}},
        separators=(",", ":"),
    ).encode()
    key = base64.b64decode(WEBHOOK_SECRET.removeprefix("whsec_"))
    digest = hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()
    headers = {
        "content-type": "application/json",
        "webhook-id": message_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(digest).decode(),
    }
    return headers, body


def received() -> dict[str, Any]:
    data: dict[str, Any] = httpx.get(f"{EVENTS}/events").json()
    return data


def check_events() -> None:
    print("Приёмник событий")
    url = f"{EVENTS}/events"
    headers, body = signed_event("stand.check")
    check("событие с верной подписью принято", httpx.post(url, headers=headers, content=body).status_code == 200)
    again = httpx.post(url, headers=headers, content=body)
    check("повтор распознан по webhook-id", again.json().get("status") == "duplicate", again.text)
    check("изменённое тело отклонено", httpx.post(url, headers=headers, content=body + b" ").status_code == 401)
    check("событие без подписи отклонено", httpx.post(url, content=body).status_code == 401)
    old_headers, old_body = signed_event("stand.check", sent_at=int(time.time()) - 3600)
    check(
        "событие часовой давности отклонено",
        httpx.post(url, headers=old_headers, content=old_body).status_code == 401,
    )


def wait_for_event(event_type: str, cluster_id: str, seconds: int = 60) -> bool:
    for _ in range(seconds):
        for item in received()["items"]:
            if item.get("type") == event_type and item.get("data", {}).get("cluster_id") == cluster_id:
                return True
        time.sleep(1)
    return False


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
    cluster_id = str(cluster.get("id"))
    check("платформа получила событие cluster.ready", wait_for_event("cluster.ready", cluster_id))
    check("чужая команда не видит кластер", carol.get(path).status_code == 403)
    check(
        "чужая команда не видит список",
        carol.get("/api/v1/tenants/team-a/clusters").status_code == 403,
    )
    check("разработчик не может удалить кластер", alice.delete(path).status_code == 403)
    check("разработчик получает kubeconfig", alice.post(f"{path}/kubeconfig").status_code == 200)
    # Приёмник один раз ответит ошибкой: сервис должен повторить доставку.
    httpx.post(f"{EVENTS}/control", json={"fail": 1})
    check("руководитель удаляет кластер", bob.delete(path).status_code == 202)
    check(
        "событие cluster.deleted доставлено после сбоя приёмника",
        wait_for_event("cluster.deleted", cluster_id, seconds=90),
    )
    check("сбой приёмника был", received()["stats"]["failed_on_purpose"] >= 1)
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
    check_events()
    if args.pier:
        check_pier(args.model)

    if failures:
        print(f"\nНе прошло проверок: {len(failures)}")
        sys.exit(1)
    print("\nВсе проверки пройдены")


if __name__ == "__main__":
    main()

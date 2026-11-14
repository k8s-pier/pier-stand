"""Приёмник событий сервиса Pier на стороне платформы.

Показывает, что должна делать платформа, чтобы принимать события:

1. проверить подпись по схеме Standard Webhooks (заголовки ``webhook-id``,
   ``webhook-timestamp``, ``webhook-signature``; подписана строка
   ``<id>.<время>.<тело>`` кодом HMAC-SHA256 с общим секретом);
2. отклонить событие, время которого далеко от текущего (защита от повторной отправки
   перехваченного события);
3. отличить повтор по ``webhook-id`` и ответить на него успехом, не обрабатывая дважды.

Проверка написана здесь заново, без кода сервиса: стенд знает о сервисе только контракт.
Нужна только стандартная библиотека Python.

    POST /events          принять событие
    GET  /events          принятые события (последние 200) и счётчики
    POST /control         {"fail": 3} отвечать ошибкой 503 на следующие три события
    GET  /healthz
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

SECRET = os.environ.get("WEBHOOK_SECRET", "")
TOLERANCE_SECONDS = int(os.environ.get("WEBHOOK_TOLERANCE_SECONDS", "300"))
PORT = int(os.environ.get("PORT", "8090"))

lock = threading.Lock()
events: deque[dict[str, Any]] = deque(maxlen=200)
seen: set[str] = set()
stats = {"accepted": 0, "duplicates": 0, "rejected": 0, "failed_on_purpose": 0}
fail_next = 0


def secret_bytes(secret: str) -> bytes:
    if secret.startswith("whsec_"):
        return base64.b64decode(secret[len("whsec_") :])
    return secret.encode()


def signature_problem(headers: Any, body: bytes) -> str | None:
    """Вернуть причину отказа или None, если подпись верна."""
    message_id = headers.get("webhook-id")
    timestamp = headers.get("webhook-timestamp")
    signatures = (headers.get("webhook-signature") or "").split()
    if not message_id or not timestamp or not signatures:
        return "нет заголовков подписи"
    try:
        sent_at = int(timestamp)
    except ValueError:
        return "время не число"
    if abs(time.time() - sent_at) > TOLERANCE_SECONDS:
        return "время события вне допустимого окна"
    signed = f"{message_id}.{timestamp}.".encode() + body
    digest = hmac.new(secret_bytes(SECRET), signed, hashlib.sha256).digest()
    expected = "v1," + base64.b64encode(digest).decode()
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        return "подпись не совпала"
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "pier-stand-events/1"

    def _reply(self, status: int, payload: Any = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._reply(200, {"status": "ok"})
        elif self.path == "/events":
            with lock:
                self._reply(200, {"stats": dict(stats), "items": list(events)})
        else:
            self._reply(404, {"detail": "нет такого пути"})

    def do_POST(self) -> None:  # noqa: N802
        global fail_next
        body = self._body()
        if self.path == "/control":
            with lock:
                fail_next = int(json.loads(body or b"{}").get("fail", 0))
            self._reply(200, {"fail": fail_next})
            return
        if self.path != "/events":
            self._reply(404, {"detail": "нет такого пути"})
            return

        problem = signature_problem(self.headers, body)
        with lock:
            if problem:
                stats["rejected"] += 1
                self._reply(401, {"detail": problem})
                return
            if fail_next > 0:
                # Изображает недоступность платформы: сервис должен повторить попытку.
                fail_next -= 1
                stats["failed_on_purpose"] += 1
                self._reply(503, {"detail": "приёмник временно недоступен"})
                return
            message_id = self.headers["webhook-id"]
            if message_id in seen:
                stats["duplicates"] += 1
                self._reply(200, {"status": "duplicate"})
                return
            seen.add(message_id)
            stats["accepted"] += 1
            events.append({"webhook_id": message_id, "received_at": int(time.time()), **json.loads(body)})
        print(f"событие {message_id}: {body.decode()}", flush=True)
        self._reply(200, {"status": "accepted"})

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


if __name__ == "__main__":
    if not SECRET:
        raise SystemExit("нужна переменная WEBHOOK_SECRET")
    print(f"приёмник событий слушает порт {PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()  # noqa: S104

"""Проверка внутри изолированного сетевого пространства. Параметры передаёт smoke.py."""

import http.client
import json
import socket
import ssl
import threading
import time
from urllib.parse import urlencode
from http.server import BaseHTTPRequestHandler, HTTPServer

if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
    raise SystemExit("Expected assertions and loopback only")
AUTH, service, operations = json.loads(input())
search = "/search" in operations
host = "ru.wikipedia.org" if search else "article.test"
link = "https://article.test/fixture"
seen = []


class Fixture(BaseHTTPRequestHandler):
    """Только один тестовый источник с собственным TLS. Внешних соединений нет."""

    def do_CONNECT(self):
        assert self.path == host + ":443"
        self.send_response(200)
        self.end_headers()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/mock/tls.pem")
        with context.wrap_socket(self.connection, server_side=True) as conn:
            Origin(conn, self.client_address, self.server)

    def log_message(self, *_):
        pass


class Origin(Fixture):
    def do_GET(self):
        assert self.headers["Host"] == host and not self.headers.get("Authorization")
        seen.append(self.path)
        if search:
            body = json.dumps({"title": "Fixture", "description": "Synthetic text",
                               "content_urls": {"desktop": {"page": link}}}).encode()
        else:
            body = b"<article><h1>Fixture</h1><p>Synthetic text</p></article>"
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if search else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def call(path, auth=AUTH, body=None):
    operation = operations[path]
    example = operation["input"]
    if body is None:
        body = example.get("body")
    if "query" in example:
        path += "?" + urlencode(example["query"])
    connection = http.client.HTTPSConnection(service, 8443, timeout=12,
                                            context=ssl.create_default_context(cafile="/edge.crt"))
    try:
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        connection.request(operation["method"], path, json.dumps(body) if body else None, headers)
        response = connection.getresponse()
        data = response.read(operation["limit"] + 1)
        assert len(data) <= operation["limit"]
        return response.status, json.loads(data) if response.status == 200 else {}
    finally:
        connection.close()


with HTTPServer(("127.0.0.1", 3128), Fixture) as proxy:
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    for _ in range(160):
        probe = http.client.HTTPConnection("127.0.0.1", 8081, timeout=1)
        try:
            probe.request("GET", "/ready")
            if probe.getresponse().status == 200:
                break
        except OSError:
            pass
        finally:
            probe.close()
        time.sleep(0.25)
    else:
        raise RuntimeError("Readiness failed")
    health = "/config" if search else "/health"
    assert call(health, None)[0] == call(health, "Bearer invalid")[0] == 403
    code, info = call(health)
    assert code == 200
    if search:
        assert {item["name"] for item in info["engines"]} == {"duckduckgo", "wikipedia"}
        code, result = call("/search")
        assert code == 200 and not result["unresponsive_engines"]
        assert any(item["url"] == link for item in result["results"])
        assert seen == ["/api/rest_v1/page/summary/Fixture"]
    else:
        assert info["status"] == "ok"
        assert call("/md", body={"url": "https://127.0.0.1/", "f": "raw"})[0] == 400
        code, result = call("/md")
        assert code == 200 and "# Fixture" in result["markdown"] and "Synthetic text" in result["markdown"]
        assert seen == ["/fixture"]
    proxy.shutdown()

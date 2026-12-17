"""Проверка внутри изолированного сетевого пространства. Параметры передаёт smoke.py."""

import asyncio
import connect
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
bing = search and operations["/search"]["input"]["query"]["engines"] == "bing"
host = ("www.bing.com" if bing else "ru.wikipedia.org") if search else "article.test"
link = "https://article.test/fixture"
seen = []


async def resolve(target, _blocked):
    # Единственная подмена в прокси. Все назначения внутри изолированного loopback.
    assert target == host
    return "127.0.0.1"


def run_tunnel():
    connect.resolve = resolve
    asyncio.run(connect.serve({"127.0.0.1"}, ["bing", "wikipedia"] if search else ["reader"], ()))


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        assert self.headers["Host"] == host and not self.headers.get("Authorization")
        seen.append(self.path)
        if bing:
            body = ('<html><body><ol id="b_results"><li class="b_algo"><h2><a href="' + link +
                    '">Fixture</a></h2><p>Synthetic text</p></li></ol></body></html>').encode()
        elif search:
            body = json.dumps({"title": "Fixture", "description": "Synthetic text",
                               "content_urls": {"desktop": {"page": link}}}).encode()
        else:
            body = b"<article><h1>Fixture</h1><p>Synthetic text</p></article>"
        self.send_response(200)
        self.send_header("Content-Type", "application/json" if search and not bing else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def call(key, auth=AUTH, body=None, query=None):
    operation = operations[key]
    path = operation["path"]
    example = operation["input"]
    if body is None:
        body = example.get("body")
    if "query" in example:
        path += "?" + (query if query is not None else urlencode(example["query"]))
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


with HTTPServer(("127.0.0.1", 443), Origin) as proxy:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/mock/tls.pem")
    proxy.socket = context.wrap_socket(proxy.socket, server_side=True)
    threading.Thread(target=run_tunnel, daemon=True).start()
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
        assert {item["name"] for item in info["engines"]} == ({"bing"} if bing else {"duckduckgo", "wikipedia"})
        code, result = call("/search")
        assert code == 200 and not result["unresponsive_engines"]
        assert any(item["url"] == link for item in result["results"])
        if bing:
            assert len(seen) == 1 and seen[0].startswith("/search?q=fixture")
        else:
            assert seen == ["/api/rest_v1/page/summary/Fixture"]
    else:
        assert info["status"] == "ok"
        assert call("POST /md", body={"url": "https://127.0.0.1/", "f": "raw"})[0] == 400
        for query in ("url=https://127.0.0.1/&f=raw", "url=https://article.test/&f=raw&f=raw",
                      "url=https://article.test/&f=other", "url=https://article.test/%zz&f=raw"):
            assert call("/md", query=query)[0] == 400
        assert not seen
        for operation in ("/md", "POST /md"):
            assert call(operation, None)[0] == 403
            code, result = call(operation)
            assert code == 200 and "# Fixture" in result["markdown"] and "Synthetic text" in result["markdown"]
        assert seen == ["/fixture?a=1&b=x%2By", "/fixture"]
    proxy.shutdown()

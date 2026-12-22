"""Проверка внутри изолированного сетевого пространства. Параметры передаёт smoke.py."""

import asyncio
import connect
import probe_search
import http.client
import json
import socket
import ssl
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
    raise SystemExit("Expected assertions and loopback only")
AUTH, service, operations, scenario = json.loads(input())
search = "/search" in operations
engine = operations["/search"]["input"]["query"]["engines"] if search else "reader"
bing = engine == "bing"
fallback = scenario == "fallback"
host = {"bing": "www.bing.com", "wikipedia": "ru.wikipedia.org",
        "braveapi": "api.search.brave.com", "reader": "article.test"}[engine]
link = "https://article.test/fixture"
seen = []


async def resolve(target, _blocked):
    # Единственная подмена в прокси. Все назначения внутри изолированного loopback.
    if not search:
        if target == "missing.test":
            raise socket.gaierror
        if target == "blocked.test":
            raise ValueError
        if target == "slow.test":
            raise TimeoutError
    assert target == host or (fallback and target == "yandex.ru")
    return "127.0.0.1"


def run_tunnel():
    connect.resolve = resolve
    asyncio.run(connect.serve({"127.0.0.1"}, probe_search.ENGINES if fallback else [engine], ()))


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        assert not self.headers.get("Authorization")
        assert self.headers["Host"] == host or (fallback and self.headers["Host"] == "yandex.ru")
        seen.append(self.path)
        status = 200
        if fallback:
            body = probe_search.response(self.headers["Host"], self.path, link)
            if body is None:
                return
        elif engine == "braveapi":
            assert self.headers["X-Subscription-Token"] == "synthetic-value-for-isolated-probe"
            if len(seen) == 1:
                body = json.dumps({"web": {"results": [{"type":"search_result", "url":link, "title":"Fixture",
                                                        "description":"Synthetic text"}]}}).encode()
            else:
                status, body = 302, b""
        elif bing and len(seen) == 2:
            body = b'<html><ol id="b_results"><li class="b_no">No results</li></ol></html>'
        elif bing and len(seen) == 3:
            status, body = {
                "captcha": (200, b'<html><div id="b_captcha"></div></html>'),
                "quota": (429, b""),
                "unknown": (200, b"<html>Unrecognized response</html>"),
                "redirect": (302, b""),
            }[scenario]
        elif bing:
            body = ('<html><body><ol id="b_results"><li class="b_algo"><h2><a href="' + link +
                    '">Fixture</a></h2><p>Synthetic text</p></li></ol></body></html>').encode()
        elif search:
            body = json.dumps({"title": "Fixture", "description": "Synthetic text",
                               "content_urls": {"desktop": {"page": link}}}).encode()
        elif self.path == "/product":
            caption = "Набор оборудования ÖМЕГА для а/м в дорожном чехле с дополнительным комплектом креплений и отвёрток"
            body = (f'<title>{caption} XX 123 456</title><nav>' + '<p>Меню</p>' * 2600 +
                    f'</nav><h1>{caption}</h1><p>Описание товара</p>'
                    '<a href="https://cdn.example.org/item.jpg">'
                    f'<img src="https://cdn.example.org/small.jpg" alt="{caption}"></a>').encode()
        elif self.path == "/navigation":
            body = (b'<base href="//news.example.org"><a href="article"><img width="24" src="/icon.jpg"></a>'
                    b'<a href="/article"></a><a href="/skip?key=excluded"></a>')
        elif self.path.startswith("/boundary/"):
            size, count = map(int, self.path.split("/")[-2:])
            content = (b"<base href='https://cdn.example.org'><article>Fixture<img src='/placeholder.jpg'>" +
                       b'<img src="https://cdn.example.org/item0.jpg">' * 70 +
                       b"".join(f'<img src="item{i}.jpg">'.encode() for i in range(count)) +
                       b"</article>")
            # На самой границе полный текст вытесняет изображения за пределы выданного фрагмента Markdown.
            start, end = (b"<article>Fixture ", b"</article>") if count == 50 else (b"<!--", b"-->")
            body = start + b"x" * (size - len(start + end + content)) + end + content
            assert len(body) == size
        elif self.path == "/redirect":
            status, body = 302, b""
        else:
            body = (b'<meta http-equiv="refresh" content="0;url=/extra"><article><h1>Fixture</h1>'
                    b'<meta property="og:image" content="https://cdn.example.org/front.webp?v=123456789012345">'
                    b'<script type="application/ld+json">{"@type":"Product","sku":"A-1",'
                    b'"image":"https://cdn.example.org/item.jpg"}</script>'
                    b'<a href="https://shop.example.org/komplekt-dlya-modeli-b-2">'
                    b'<img src="//cdn.example.org/files/f0837779-b5ef-4c48-bfaa-1bc43f9d2281.jpg" alt="B-2"></a>'
                    b'<img src="https://cdn.example.org/rejected.jpg?sig=excluded">'
                    b'<script src="/other">hidden()</script><img src="/extra"><iframe src="/extra"></iframe>'
                    b'<a href="javascript:alert(1)">Text</a><p>Synthetic text</p><table>'
                    b'<tr><th>One</th><th>Two</th></tr><tr><td>A</td><td>12</td></tr></table></article>')
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "https://" + host + "/extra")
        self.send_header("Content-Type", "application/json" if search and not bing else "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not search and len(body) > 10 * 1024 * 1024:
            # При объявленном превышении обработчик закрывает соединение до чтения тела.
            return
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
        if not search:
            assert len(data) <= (20 if key == "/md" else 16) * 1024
        return response.status, json.loads(data) if response.status in (200, 422) else {}
    finally:
        connection.close()


with (ThreadingHTTPServer if fallback else HTTPServer)(("127.0.0.1", 443), Origin) as proxy:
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
    if fallback:
        assert {item["name"] for item in info["engines"]} == set(probe_search.ENGINES)
        probe_search.check(call, seen, link)
    elif search:
        expected = {"duckduckgo", "wikipedia"} if engine == "wikipedia" else {engine}
        assert {item["name"] for item in info["engines"]} == expected
        assert "synthetic-value-for-isolated-probe" not in json.dumps(info)
        code, result = call("/search")
        assert code == 200 and not result["unresponsive_engines"]
        assert any(item["url"] == link for item in result["results"])
        if bing:
            assert len(seen) == 1 and seen[0].startswith("/search?q=fixture")
            query = parse_qs(urlsplit(seen[0]).query)
            assert query["setlang"] == ["ru"]
            if scenario == "captcha":
                assert query["mkt"] == ["en-gb"] and "cc" not in query
            else:
                assert "mkt" not in query
            code, result = call("/search", query="q=empty&language=ru-RU&engines=bing&format=json")
            assert code == 200 and result["results"] == [] and result["unresponsive_engines"] == []
            code, result = call("/search", query="q=issue&language=ru-RU&engines=bing&format=json")
            errors = {"captcha":"CAPTCHA", "quota":"too many requests", "unknown":"parsing error", "redirect":"access denied"}
            assert code == 200 and result["results"] == [] and len(seen) == 3
            assert result["unresponsive_engines"] == [["bing",errors[scenario]]], result["unresponsive_engines"]
        elif engine == "braveapi":
            code, result = call("/search", query="q=redirect&engines=braveapi&format=json")
            assert code == 200 and not result["results"] and len(seen) == 2
            assert result["unresponsive_engines"] == [["braveapi", "server API error"]]
        else:
            assert seen == ["/api/rest_v1/page/summary/Fixture"]
    else:
        assert info["status"] == "ok"
        assert call("POST /md", body={"url": "https://127.0.0.1/", "f": "raw"})[0] == 400
        assert call("/md", query="url=https://127.0.0.1/&f=raw") == (422, {"error": "CRAWL_POLICY"})
        for query in ("url=https://article.test/&f=raw&f=raw",
                      "url=https://article.test/&f=other", "url=https://article.test/%zz&f=raw"):
            assert call("/md", query=query)[0] == 400
        for target, reason in (("missing", "DNS"), ("blocked", "POLICY"), ("slow", "TIMEOUT")):
            assert call("/md", query=f"url=https://{target}.test/&f=raw") == (422, {"error": "CRAWL_" + reason})
        assert not seen
        for operation in ("/md", "POST /md"):
            assert call(operation, None)[0] == 403
            code, result = call(operation)
            assert code == 200 and "# Fixture" in result["markdown"] and "Synthetic text" in result["markdown"]
            assert result["images"] == [
                {"url": "https://cdn.example.org/item.jpg", "alt": "A-1"},
                {"url": "https://cdn.example.org/front.webp"},
                {"url": "https://cdn.example.org/files/f0837779-b5ef-4c48-bfaa-1bc43f9d2281.jpg",
                 "alt": "B-2", "href": "https://shop.example.org/komplekt-dlya-modeli-b-2"},
            ]
            assert "rejected" not in json.dumps(result) and "excluded" not in json.dumps(result)
            text = result["markdown"]
            assert all(item in text for item in ("| One | Two |", "| --- | --- |", "| A | 12 |"))
            assert all(item not in text for item in ("javascript:", "/extra", "/other", "hidden()"))
        code, result = call("/md", query="url=https://article.test/product&f=raw")
        assert code == 200 and result["markdown_truncated"] and result["title"].endswith("XX 123 456")
        assert result["markdown"].startswith("# ") and "Описание товара" in result["markdown"]
        assert result["images"] == [{"url": "https://cdn.example.org/item.jpg", "alt": result["title"][:-11]}]
        assert call("/md", query="url=https://article.test/redirect&f=raw") == (422, {"error": "CRAWL_REDIRECT"})
        assert seen == ["/fixture?a=1&b=x%2By", "/fixture", "/product", "/redirect"]
        assert call("/md", query="url=https://article.test/redirect&f=raw&follow=safe")[0] == 200
        assert seen[-2:] == ["/redirect", "/extra"]
        code, result = call("/md", query="url=https://article.test/navigation&f=raw")
        assert code == 200 and result["links"] == ["https://news.example.org/article"]
        assert not result["markdown"].strip() and "images" not in result and seen[-1] == "/navigation"
        limit = 10 * 1024 * 1024
        for size, count in ((limit - 1, 49), (limit, 50), (limit, 51), (limit + 1, 51)):
            code, result = call("/md", query=f"url=https://article.test/boundary/{size}/{count}&f=raw")
            if size > limit:
                assert (code, result) == (422, {"error": "CRAWL_LIMIT"})
            else:
                assert code == 200 and "Fixture" in result["markdown"]
                assert result["images"] == [{"url": f"https://cdn.example.org/item{i}.jpg"} for i in range(min(count, 50))]
                assert result.get("images_truncated", False) == (count > 50)
                if count == 50:
                    assert result["markdown_truncated"]
    proxy.shutdown()

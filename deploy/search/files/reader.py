"""Ограниченный профиль Crawl4AI. Одна статическая HTML-страница без переходов."""

import http.client
import json
import os
import re
import ssl
from urllib.parse import quote, urlsplit

from crawl4ai.markdown_generation_strategy import DefaultMarkdownGenerator


def fetch(url):
    """Проверяем имя до CONNECT. Проверка адреса и закрепление DNS принадлежат прокси."""
    if not isinstance(url, str) or len(url) > 2048 or not re.fullmatch(
        r"https://[a-zA-Z0-9.-]+(/[^ #\\\x00-\x1f\x7f]*)?", url
    ):
        raise ValueError
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or len(host) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host
    ) or host.endswith((".localhost", ".local", ".internal", ".svc", ".lan")):
        raise ValueError
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="/%:@!$&'()*+,;=?-._~")
    connection = http.client.HTTPSConnection(
        os.environ["PROXY_IPV4"], 3128, timeout=8, context=ssl.create_default_context()
    )
    try:
        connection.set_tunnel(host, 443)
        connection.request("GET", path, headers={"Host": host, "Accept": "text/html"})
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "text/html":
            raise OSError
        if response.getheader("Content-Encoding", "identity") != "identity":
            raise OSError
        page = response.read(1048577)
        if len(page) > 1048576:
            raise OSError
        return page.decode("utf-8", errors="replace")
    finally:
        connection.close()


def application(environ, start_response):
    """Не передаём входные заголовки, ошибки источника и отладочный вывод клиенту."""
    status, payload = "404 Not Found", b"{}"
    route = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    if route == ("GET", "/health"):
        status, payload = "200 OK", b'{"status":"ok"}'
    elif route == ("POST", "/md"):
        try:
            length = int(environ.get("CONTENT_LENGTH") or "0")
            if not 0 < length <= 4096 or environ.get("CONTENT_TYPE", "").split(";")[0] != "application/json":
                raise ValueError
            body = json.loads(environ["wsgi.input"].read(length))
            if not isinstance(body, dict) or set(body) != {"url", "f"} or body["f"] != "raw":
                raise ValueError
            page = fetch(body["url"])
            markdown = DefaultMarkdownGenerator().generate_markdown(page, base_url=body["url"]).raw_markdown
            if not markdown.strip() or markdown.startswith("Error converting HTML"):
                raise OSError
            payload = json.dumps({"markdown": markdown}, ensure_ascii=False).encode()
            if len(payload) > 32768:
                raise OSError
            status = "200 OK"
        except ValueError:
            status, payload = "400 Bad Request", b"{}"
        except Exception:
            status, payload = "502 Bad Gateway", b"{}"
    start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
    return [payload]

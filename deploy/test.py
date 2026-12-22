"""Локальная проверка манифестов без кластера, загрузки образов и секретов оператора."""

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch

import jsonschema
import yaml

CHART = Path(__file__).parent / "search"
NAMESPACE = "kodex-integrations"
APPS = ("searxng", "crawl4ai")
SCHEMA = "d3b0cdc2fda15c753206d25ab459dc7c12df64e2fd652b6809687471ea751c37"
SCHEMA_NAMES = {
    "Deployment": "apps.v1", "ConfigMap": "core.v1",
    "Service": "core.v1", "NetworkPolicy": "networking.v1",
}


def render(names, invalid=None, *, values=None):
    """Имена и координаты образов существуют только внутри синтетической проверки."""
    flags = {
        "gatewayNamespace": "test-gateway",
        "proxyIPv4": "192.0.2.10",
        "edgeImage": "test.invalid/edge@sha256:" + "1" * 64,
        "searxng.serverSecret": "test-server",
    }
    for i, app in enumerate(names):
        flags[app + ".enabled"] = "true"
        flags[app + ".image"] = f"test.invalid/{app}@sha256:" + str(i + 2) * 64
        flags[app + ".edgeSecret"] = app + "-test"
    flags.update(values or {})
    flags.update(invalid or {})
    args = ["helm", "template", "test", str(CHART), "--namespace", NAMESPACE]
    for key, value in flags.items():
        args.extend(["--set", key + "=" + value])
    result = subprocess.run(args, capture_output=True, text=True)
    if invalid:
        assert result.returncode != 0, invalid
        return []
    assert result.returncode == 0, result.stderr
    return list(yaml.safe_load_all(result.stdout))


def verify(manifests, names, definitions):
    assert len(manifests) == 4 * len(names)
    for doc in manifests:
        kind = doc["kind"]
        name = "io.k8s.api." + SCHEMA_NAMES[kind] + "." + kind
        schema = {"definitions": definitions, "$ref": "#/definitions/" + name}
        jsonschema.Draft4Validator(schema).validate(doc)
        assert doc["metadata"]["namespace"] == NAMESPACE
    for app in names:
        docs = {d["kind"]: d for d in manifests if d["metadata"]["name"] == app}
        labels = {"app.kubernetes.io/name": app}
        assert set(docs) == set(SCHEMA_NAMES)
        service = docs["Service"]["spec"]
        assert service["selector"] == labels and service["type"] == "ClusterIP"
        assert service["ports"] == [{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 8443}]
        policy = docs["NetworkPolicy"]["spec"]
        assert policy == {
            "podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "test-gateway"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "integration-gateway", "app.kubernetes.io/component": "integration-worker"}},
            }], "ports": [{"protocol": "TCP", "port": 8443}]}],
            "egress": [{"to": [{"ipBlock": {"cidr": "192.0.2.10/32"}}],
                        "ports": [{"protocol": "TCP", "port": 3128}]}],
        }
        pod = docs["Deployment"]["spec"]["template"]
        assert pod["metadata"]["labels"] == labels
        spec = pod["spec"]
        assert spec["automountServiceAccountToken"] is False
        assert spec["securityContext"]["runAsNonRoot"] is True
        assert spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        edge, worker = spec["containers"]
        assert edge["readinessProbe"]["httpGet"] == {"path": "/ready", "port": 8081}
        assert all(m["name"] != "edge" for m in worker["volumeMounts"])
        for c in (edge, worker):
            assert "@sha256:" in c["image"] and c["resources"]["limits"]
            security = c["securityContext"]
            assert security["readOnlyRootFilesystem"] and not security["allowPrivilegeEscalation"]
            assert security["capabilities"]["drop"] == ["ALL"]
        data = docs["ConfigMap"]["data"]
        if app == "searxng":
            settings = yaml.safe_load(data["settings.yml"])
            assert settings["outgoing"]["proxies"]["all://"] == ["http://192.0.2.10:3128"]
            assert "json" in settings["search"]["formats"]
        else:
            verify_reader(data["reader.py"])
        verify_edge(data["edge.cfg"], app)


def verify_reader(source):
    """Имитируются транспорт и Markdown. Реальная библиотека в образе проверяется отдельно."""
    module = Mock()
    generator = module.DefaultMarkdownGenerator.return_value
    generator.generate_markdown.return_value.raw_markdown = "Readable text"
    reader = {}
    with patch.dict(sys.modules, {"crawl4ai.markdown_generation_strategy": module}):
        exec(compile(source, "reader.py", "exec"), reader)
    def request(url):
        data = json.dumps({"url": url, "f": "raw"}).encode()
        context = {"PATH_INFO": "/md", "REQUEST_METHOD": "POST", "CONTENT_TYPE": "application/json",
                   "CONTENT_LENGTH": str(len(data)), "wsgi.input": io.BytesIO(data)}
        status = Mock()
        result = reader["application"](context, status)
        return status.call_args.args[0], json.loads(result[0])
    with patch.dict(os.environ, {"PROXY_IPV4": "192.0.2.10"}), patch.object(http.client, "HTTPSConnection") as https:
        for host in ("127.0.0.1", "169.254.169.254", "localhost", "[::1]", "cluster.svc", "a.internal", "example.org:8080", "user@example.org"):
            assert request("https://" + host)[0].startswith("400")
        assert not https.called
        connection = https.return_value
        response = connection.getresponse.return_value
        response.status = 302
        response.getheader.return_value = "https://127.0.0.1/"
        assert request("https://example.org/")[0].startswith("502")
        assert connection.request.call_count == 1
        response.status = 200
        response.headers.get_content_type.return_value = "text/html"
        response.headers.get_all.return_value = ["text/html"]
        response.getheader.side_effect = lambda name, default=None: default
        response.read.return_value = b"<article>Readable text</article>"
        assert request("https://example.org/article") == ("200 OK", {"markdown": "Readable text"})
        assert https.call_args.args == ("192.0.2.10", 3128)
        assert https.call_args.kwargs["context"].verify_mode == ssl.CERT_REQUIRED
        connection.set_tunnel.assert_called_with("example.org", 443)
        verify_images(reader, connection, response, request)
        response.read.return_value = b"<article>Readable text</article>"
        generator.generate_markdown.return_value.raw_markdown = "x" * 32769
        assert request("https://example.org/")[1]["markdown_truncated"]


def verify_images(reader, connection, response, request):
    """Карточки, порядок и границы проверяются на локальных HTML без загрузок изображений."""
    base = "https://shop.example.org/products/list?category=parts"
    response.read.return_value = """
        <img src="/logo.gif"><img width="1" src="/pixel.gif">
        <meta property="og:image" content="//cdn.example.org/item.webp">
        <meta name="twitter:image" content="/cover.jpeg">
        <script type="application/ld+json">broken</script>
        <script type="application/ld+json">{"@graph":[{"@type":"Organization","image":"/wrong.jpg"},
          {"@type":["Product"],"sku":"П-12","url":"/p/a","image":[{"contentUrl":"/a.avif"},
          {"url":"https://cdn.example.org/item.webp"}]}]}</script>
        <a href="/p/b"><img alt="П-13" data-src="b.png" src="placeholder.jpg"></a>
        <a href="/p/c" title="П-14"><img alt="Продукт" src="../c.jpg"></a>
        <img src="/other.jpg">
    """.encode()
    calls = connection.request.call_count
    assert request(base) == ("200 OK", {"markdown": "Readable text", "images": [
        {"url": "https://shop.example.org/a.avif", "alt": "П-12", "href": "https://shop.example.org/p/a"},
        {"url": "https://cdn.example.org/item.webp", "alt": "П-12", "href": "https://shop.example.org/p/a"},
        {"url": "https://shop.example.org/cover.jpeg"},
        {"url": "https://shop.example.org/products/b.png", "alt": "П-13", "href": "https://shop.example.org/p/b"},
        {"url": "https://shop.example.org/c.jpg", "alt": "П-14", "href": "https://shop.example.org/p/c"},
        {"url": "https://shop.example.org/other.jpg"},
    ]})
    assert connection.request.call_count == calls + 1
    file = "f0837779-b5ef-4c48-bfaa-123456789012"
    card = "/catalog/komplekt-dlya-ustanovki-model-abc-321/"
    response.read.return_value = f'<a href="{card}"><img src="/files/{file}.jpg" alt="Продукт"></a>'.encode()
    assert request(base) == ("200 OK", {"markdown": "Readable text", "images": [
        {"url": f"https://shop.example.org/files/{file}.jpg", "alt": "Продукт",
         "href": "https://shop.example.org" + card},
    ]})
    for target in (f"/p/{file}", "/item/short-name-with-token-abc", "/p/auth/readable-catalog-model-long",
                   "/p/ab04-ab04-ab04-ab04-ab04-ab04", card + "?id=42"):
        assert not reader["public_url"](base, target)
    bitrix = "ab9k1tyutr4er65h123q123u7juj423h"
    paths = [f"/upload/iblock/692/{bitrix}.jpg", f"/upload/resize_cache/iblock/692/298_298_1/{bitrix}.jpg"]
    response.read.return_value = "".join(f'<img src="{path}">' for path in paths).encode()
    assert request(base) == ("200 OK", {"markdown": "Readable text", "images": [
        {"url": "https://shop.example.org" + path} for path in paths
    ]})
    caption = "Набор аксессуаров ÖМЕГА для а/м серии А в транспортировочном чехле с дополнительным комплектом креплений"
    title = caption + " XX 123 456"
    menu = "".join(f'<a href="/section/{n}"><img src="/nav/{n}.png" alt="Раздел {n}"></a>' for n in range(10))
    page = (f"<title>{title}</title>{menu}<h1>{caption}</h1>"
            f'<a href="{paths[0]}"><img width="298" height="298" src="{paths[1]}" alt="{caption}"></a>'
            '<a href="/next.jpg"><img src="/smaller.jpg" alt="Другой товар"></a>')
    text = "# " + caption + "\nОписание и условия доставки"
    result = json.loads(reader["response_body"](page, base, "Меню\n" * 8000 + text))
    assert result["title"] == title and result["markdown_truncated"] and result["markdown"] == text
    assert result["images"][0] == {"url": "https://shop.example.org" + paths[0], "alt": caption}
    assert result["images"][1]["url"] == "https://shop.example.org/next.jpg"
    page = ('<title>Номер token hidden</title><img src="/logo.png"><img src="/basket.gif"><img src="/vk-2.png">'
            '<img src="/other.jpg" width="24"><img src="/buttons/search.png"><img src="/social/a.png">'
            '<a href="/large.jpg?signature=test"><img src="/actual.jpg" alt="secret"></a>')
    assert json.loads(reader["response_body"](page, base, "text")) == {
        "markdown": "text", "images": [{"url": "https://shop.example.org/actual.jpg"}],
    }
    photo = "/public/item.JPG"
    path = "/shop/AB12345-komplekt-dlya-modeli"
    for version in ("1", "123456789012345", "1234567890123456"):
        response.read.return_value = f'<a href="{path}"><img src="{photo}?v={version}"></a>'.encode()
        assert request(base) == ("200 OK", {"markdown": "Readable text", "images": [
            {"url": "https://shop.example.org" + photo, "href": "https://shop.example.org" + path},
        ]})
    assert not reader["public_url"](base, path + "?v=1")
    rejected = (
        photo + "?v=", photo + "?v=12345678901234567", photo + "?v=1&amp;sig=hidden",
        photo + "?v=1&amp;v=2", photo + "?v=1#hidden", photo + "?v=1.3", photo + "?v=１２",
        photo + "?V=123", photo + "?v=1%26sig", photo + "?v=1?key=hidden", photo + "?id=123",
        "https://127.0.0.1/a.png", "//169.254.169.254/a.png", "https://[::1]/a.png", "//a.cluster.local/b.png",
        "https://localhost/a.jpg", "//a.internal/b.png", "//a.svc/b.jpg", "https://user@shop.example.org/a.jpg",
        "https://shop.example.org:443/a.jpg", "http://example.org/a.jpg", "javascript:a.jpg", "data:image/png",
        "/a.jpg?size=2&amp;sig=hidden", "/a.jpg#hidden", "/a%3fsig.jpg", "/token/a.jpg", "/signed/a.jpg",
        paths[0] + "?signature=x", paths[1] + "#hidden", f"/files/{bitrix}.jpg",
        f"/upload/iblock/692/{bitrix}a.jpg", "/upload/iblock/692/token" + "a" * 27 + ".jpg",
        f"/token/{file}.jpg", f"/files/{file}.jpg?sig=hidden", f"/files/{file}/photo.jpg",
        "/files/f0837779-b5ef-3c48-bfaa-1bc43f9d2281.jpg", "/s--fake--/item.jpg", "/signed-order/photo.jpg",
        "/aaaaaaaaaaaaaaaaaaaaaaaa.jpg", "/1.svg", "/.env/a.jpg", "/a/" * 120 + "file.jpg",
    )
    response.read.return_value = "".join(f'<img src="{url}">' for url in rejected).encode()
    assert request(base) == ("200 OK", {"markdown": "Readable text"})
    page = '<base href="https://cdn.example.org/"><a href="/b?token=hidden"><img src="a.jpg" alt="Секрет"></a>'
    encode = reader["response_body"]
    boundary = 16 * 1024
    size = boundary - len(encode(page, base, ""))
    assert len(encode(page, base, "x" * size)) == boundary
    assert b"markdown_truncated" not in encode(page, base, "x" * size)
    catalog = """<script type="application/ld+json">
      {"@type":"ItemList", "itemListElement":[{"item":{"@type":"Product","name":"Модель 123",
      "image":"https://shop.example.org/p.jpg","url":"/p?id=123"}}]}</script>"""
    assert json.loads(encode(catalog, base, "Текст"))["images"] == [
        {"url": "https://shop.example.org/p.jpg", "alt": "Модель 123"},
    ]
    assert "images" not in json.loads(encode('<base href="http://example.org/"><img src="photo.jpg">', base, "x"))
    for text in ("x" * (size + 1), "ё😀" * 9000, "<>&" * 4000, "A\u2028\u2029" * 3000):
        payload = encode(page, base, text)
        assert len(payload) <= boundary and b"<" not in payload and b"&" not in payload
        result = json.loads(payload)
        assert result["images"] == [{"url": "https://cdn.example.org/a.jpg"}]
        assert result["markdown_truncated"] and text.startswith(result["markdown"]) and result["markdown"].strip()


class Origin(BaseHTTPRequestHandler):
    """Только локальная имитация сервиса, без журнала входных запросов."""

    def do_GET(self):
        if self.headers.get("Authorization") or self.headers.get("Cookie"):
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.do_GET()

    def log_message(self, *_):
        pass


def verify_tls(config, app, directory, auth):
    """Используем настоящий TLS только между процессами синтетической проверки."""
    with HTTPServer(("127.0.0.1", 0), Origin) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as public, socket.socket() as health:
            public.bind(("127.0.0.1", 0))
            health.bind(("127.0.0.1", 0))
            public_port, probe_port = public.getsockname()[1], health.getsockname()[1]
        backend_port = 8080 if app == "searxng" else 11235
        fixture = config.replace("bind :8443", f"bind 127.0.0.1:{public_port}")
        fixture = fixture.replace("bind :8081", f"bind 127.0.0.1:{probe_port}")
        fixture = fixture.replace(f"127.0.0.1:{backend_port} check", f"127.0.0.1:{server.server_port} check")
        local = directory / "local.cfg"
        local.write_text(fixture)
        process = subprocess.Popen(["haproxy", "-db", "-f", local], stdout=subprocess.DEVNULL)
        try:
            for _ in range(80):
                probe = http.client.HTTPConnection("127.0.0.1", probe_port, timeout=1)
                try:
                    probe.request("GET", "/ready")
                    if probe.getresponse().status == 200:
                        break
                except OSError:
                    pass
                finally:
                    probe.close()
                time.sleep(0.1)
            else:
                raise RuntimeError("Probe did not become ready")
            context = ssl.create_default_context(cafile=str(directory / "cert"))

            def call(path, credential=None, method="GET"):
                connection = http.client.HTTPSConnection("localhost", public_port, context=context, timeout=3)
                headers = {"Cookie": "discard=true"}
                if credential:
                    headers["Authorization"] = credential
                try:
                    connection.request(method, path, body=b"{}" if method == "POST" else None, headers=headers)
                    response = connection.getresponse()
                    response.read()
                    return response.status
                finally:
                    connection.close()

            path = "/config" if app == "searxng" else "/health"
            assert call(path) == 403
            assert call(path, "Bearer invalid") == 403
            assert call(path, auth) == 200
            assert call("/admin", auth) == 403
            assert call(path, auth, "POST") == 403
            if app == "searxng":
                assert call("/search?q=synthetic&format=json", auth) == 200
            else:
                assert call("/md", auth, "POST") == 200
                assert call("/md", auth) == 403
                assert call("/md?url=https%3A%2F%2Fexample.org&f=raw", auth) == 200
        finally:
            process.terminate()
            process.wait(timeout=5)
            server.shutdown()
            thread.join(timeout=3)


def verify_edge(config, app):
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        combined = directory / "tls.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", "key", "-out", "cert"], cwd=work, check=True, capture_output=True)
        combined.write_bytes((directory / "cert").read_bytes() + (directory / "key").read_bytes())
        auth = "Bearer " + secrets.token_hex(32)
        (directory / "authorization.sha256").write_text(hashlib.sha256(auth.encode()).hexdigest() + "\n")
        cfg = directory / "edge.cfg"
        cfg.write_text(config.replace("/run/edge", work))
        subprocess.run(["haproxy", "-c", "-f", cfg], check=True)
        verify_tls(cfg.read_text(), app, directory, auth)


def verify_parameters():
    """Проверяем выбор источников, смену ревизии и отказ для неверных значений."""
    contact = "https://operator.test/contact"
    revisions = []
    for value in ("", contact, "https://operator.test/help"):
        docs = render(APPS, values={"searxng.contactURL": value})
        search = {doc["kind"]: doc for doc in docs if doc["metadata"]["name"] == "searxng"}
        settings = yaml.safe_load(search["ConfigMap"]["data"]["settings.yml"])
        engines = ["duckduckgo", "wikipedia"] if value else ["duckduckgo"]
        assert settings["use_default_settings"]["engines"]["keep_only"] == engines
        assert settings.get("general", {}).get("contact_url", "") == value
        assert settings["plugins"] == {}
        pod = search["Deployment"]["spec"]["template"]
        revisions.append(pod["metadata"]["annotations"]["config-revision"])
    assert len(set(revisions)) == 3
    for invalid in (
        {"searxng.contactURL": "https://user@example.org/"}, {"searxng.contactURL": "http://example.org"},
        {"searxng.contactURL": "https://example.org/?private"},
        {"proxyIPv4": "169.254.169.254"}, {"proxyIPv4": "0.0.0.0/0"}, {"proxyIPv4": "127.0.0.1"},
        {"edgeImage": "test.invalid/edge:latest"}, {"searxng.image": ""}, {"crawl4ai.edgeSecret": "searxng-test"},
        {"crawl4ai.authorizationSecret": "test-server"},
        {"crawl4ai.authorizationSecret": "searxng-test"},
        {"searxng.authorizationSecret": "invalid/name"},
        {"searxng.authorizationSecret": ""},
        {"searxng.authorizationSecret": "same", "crawl4ai.authorizationSecret": "same"},
        {"gatewayNamespace": ""}, {"searxng.serverSecret": ""},
        {"searxng.serverSecret":"searxng-test"}, {"searxng.enabled":"false-string"}, {"crawl4ai.token": "invalid"},
    ):
        render(APPS, invalid)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    raw = Path(sys.argv[1]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA
    definitions = json.loads(raw)["definitions"]
    for entry in definitions.values():
        if entry.get("format") == "int-or-string":
            entry["type"] = ["integer", "string"]
        if entry.get("properties"):
            entry.setdefault("additionalProperties", False)
    subprocess.run(["helm", "lint", "--strict", CHART], check=True)
    for names in ((), APPS[:1], APPS[1:], APPS):
        verify(render(names), names, definitions)
    for name in APPS:
        manifests = render(APPS, values={name + ".authorizationSecret": name + "-auth"})
        verify(manifests, APPS, definitions)
        for doc in manifests:
            if doc["kind"] != "Deployment":
                continue
            spec = doc["spec"]["template"]["spec"]
            edge, = [v for v in spec["volumes"] if v["name"] == "edge"]
            if doc["metadata"]["name"] != name:
                assert "projected" not in edge and "secret" in edge
                continue
            assert edge == {"name": "edge", "projected": {"defaultMode": 288, "sources": [
                {"secret": {"name": name + "-test", "items": [{"key": "tls.pem", "path": "tls.pem"}]}},
                {"secret": {"name": name + "-auth", "items": [
                    {"key": "authorization.sha256", "path": "authorization.sha256"}]}},
            ]}}
    verify_parameters()
    print("Synthetic checks passed")

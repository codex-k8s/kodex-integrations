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
        response.getheader.return_value = "identity"
        response.read.return_value = b"<article>Readable text</article>"
        assert request("https://example.org/article") == ("200 OK", {"markdown": "Readable text"})
        assert https.call_args.args == ("192.0.2.10", 3128)
        assert https.call_args.kwargs["context"].verify_mode == ssl.CERT_REQUIRED
        connection.set_tunnel.assert_called_with("example.org", 443)
        generator.generate_markdown.return_value.raw_markdown = "x" * 32769
        assert request("https://example.org/")[0].startswith("502")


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
    verify_parameters()
    print("Synthetic checks passed")

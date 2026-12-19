"""Проверки исходящих ограничений, managed-манифестов и одноразовых секретов без кластера."""

import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

import jsonschema
import yaml

import connect
import local
from search.files.provider import materialize
from search.files.kodex_api import project
from test import APPS, SCHEMA, SCHEMA_NAMES, render


class Managed(unittest.TestCase):
    def test_synthetic_answer_is_not_a_source(self):
        stub = {"engine": "yandex", "title": "GENANSWER_BSA", "url": "http://yandex.ru/genanswer_fake_BSA"}
        valid = [dict(stub, url="https://example.org/genanswer_fake_BSA"),
                 dict(stub, url="https://yandex.ru/articles/1")]
        card = {"engine": "yandex", "title": "ECOM_GROUP_ENCYCLOPEDIA",
                "url": "https://yandex.ru/ecom_group_encyclopedia?from=upper"}
        valid.append(dict(card, url="https://example.org/ecom_group_encyclopedia?from=upper"))
        source = {"query": "тест", "unresponsive_engines": [], "results": [stub, card, *valid]}
        data = json.loads(project(source, {}))
        self.assertEqual(data["results"], valid)
        self.assertEqual((data["page_results"], data["omitted_results"]), (5, 2))

    def test_image_budget(self):
        source = {"query": "тест", "unresponsive_engines": [["bing", "CAPTCHA"]],
                  "results": [{"url": "https://example.org/" + "x" * 17000}]}
        for i in range(35):
            source["results"].append({"url": f"https://example.org/{i}?a=1&b=2", "title": "Снимок <&>" * 25,
                                      "img_src": f"https://example.org/{i}.jpg", "thumbnail": "x" * 4096})
        body = project(source, {"bing images": ["images"]})
        self.assertLessEqual(len(body), 16384)
        data = json.loads(body)
        self.assertEqual(data["unresponsive_engines"], source["unresponsive_engines"])
        self.assertEqual(data["page_results"], 36)
        self.assertGreater(data["omitted_results"], 1)
        self.assertEqual(len(data["results"]) + data["omitted_results"], 36)
        self.assertEqual(data["results"][0]["url"], source["results"][1]["url"])
        self.assertEqual(data["results"][0]["img_src"], "https://example.org/0.jpg")
        self.assertNotIn("thumbnail", data["results"][0])

    def test_servers(self):
        for names in (APPS, APPS[:1], APPS[1:]):
            params = {"managed": "true", "gatewayNamespace": "kodex-system", "searxng.engines": "{bing}",
                      "crawl4ai.proxyIPv4": "192.0.2.11"}
            docs = render(names, values=params)
            types = {**SCHEMA_NAMES, "Role": "rbac.v1", "RoleBinding": "rbac.v1"}
            for doc in docs:
                kind = doc["kind"]
                key = "io.k8s.api." + types[kind] + "." + kind
                schema = {"definitions": definitions, "$ref": "#/definitions/" + key}
                jsonschema.Draft4Validator(schema).validate(doc)
                if kind == "Deployment":
                    spec = doc["spec"]
                    self.assertEqual(spec["replicas"], 0)
                    for item in (doc, spec["template"]):
                        self.assertEqual(item["metadata"]["labels"]["integrations.kodex.io/managed"], "search")
                    self.assertEqual(doc["metadata"]["labels"]["app.kubernetes.io/managed-by"], "Helm")
                if kind == "NetworkPolicy":
                    suffix = "10" if doc["metadata"]["name"] == "searxng" else "11"
                    self.assertEqual(doc["spec"]["egress"], [
                        {"to": [{"ipBlock": {"cidr": "192.0.2." + suffix + "/32"}}],
                         "ports": [{"protocol": "TCP", "port": 3128}]}
                    ])
            by_kind = {d["kind"]: d for d in docs}
            self.assertEqual(by_kind["Role"]["rules"], [
                {"apiGroups": ["apps"], "resources": [resource], "verbs": [verb], "resourceNames": list(names)}
                for resource, verb in (("deployments", "get"), ("deployments/scale", "update"))
            ])
            self.assertEqual(by_kind["RoleBinding"]["subjects"],
                             [{"kind": "ServiceAccount", "name": "control-plane", "namespace": "kodex-system"}])

    def test_image_search(self):
        names = ["bing", "bing images", "yandex", "yandex images"]
        params = {"searxng.engines": "{" + ",".join(names) + "}", "searxng.defaultLanguage": "ru-RU"}
        docs = {d["kind"]: d for d in render(["searxng"], values=params)}
        settings = yaml.safe_load(docs["ConfigMap"]["data"]["settings.yml"])
        self.assertEqual(settings["use_default_settings"]["engines"]["keep_only"], names)
        self.assertEqual([e["name"] for e in settings["engines"]], names)
        for engine in settings["engines"]:
            self.assertFalse(engine["disabled"])
            self.assertFalse(engine["enable_http3"])
            if engine["name"].startswith("yandex"):
                self.assertEqual(engine["base_url"], "https://yandex.ru")
                self.assertEqual(connect.ENGINES[engine["name"]], {"yandex.ru"})
            else:
                self.assertEqual(connect.ENGINES[engine["name"]], {"www.bing.com"})
        self.assertNotIn("engine", settings["engines"][1])

    def test_proxy_engines(self):
        with patch.object(local, "command", return_value="192.0.2.15") as command:
            for engines in ([], ["reader"], ["bing,reader"], ["unknown"]):
                with self.assertRaises(ValueError):
                    local.proxy("searxng", "test", [], [], engines)
            command.assert_not_called()
            local.proxy("searxng", "test", ["192.0.2.10"], [], ["bing images", "yandex"])
            self.assertEqual(command.call_args_list[0].args[0][-1], "bing images,yandex")

    def test_sources(self):
        params = {"searxng.engines": "{bing,braveapi}", "searxng.braveSecret": "provider",
                  "searxng.bingMarket": "en-GB", "searxng.defaultLanguage": "ru-RU"}
        docs = {d["kind"]: d for d in render(["searxng"], values=params)}
        settings = yaml.safe_load(docs["ConfigMap"]["data"]["settings.yml"])
        self.assertEqual(settings["use_default_settings"]["engines"]["keep_only"], ["bing", "braveapi"])
        self.assertTrue(all(not e["disabled"] and not e["enable_http3"] and "api_key" not in e
                            for e in settings["engines"]))
        pod = docs["Deployment"]["spec"]["template"]["spec"]
        self.assertEqual(settings["search"]["default_lang"], "ru-RU")
        self.assertEqual(settings["engines"][0]["market"], "en-GB")
        code = docs["ConfigMap"]["data"]
        mounts = pod["containers"][1]["volumeMounts"]
        for entry in settings["engines"]:
            module = "kodex_" + entry["name"]
            self.assertEqual(entry["engine"], module)
            path = module + ".py"
            self.assertIn(path, code)
            self.assertIn({"name": "config", "subPath": path,
                           "mountPath": "/usr/local/searxng/searx/engines/" + path, "readOnly": True}, mounts)
        init, = pod["initContainers"]
        self.assertEqual(init["name"], "provider-settings")
        for worker in pod["containers"]:
            self.assertNotIn("provider", [m["name"] for m in worker["volumeMounts"]])
        for invalid in ({"searxng.braveSecret": "test-key"}, {"searxng.engines": "{braveapi}"},
                        {"searxng.engines": "{arbitrary}"}, {"searxng.engines": "{bing,bing}"},
                        {**params, "searxng.braveSecret": "test-server"},
                        {"managed": "true"}, {"crawl4ai.proxyIPv4": "127.0.0.1"},
                        {"searxng.bingMarket": "en-GB"}, {**params, "searxng.bingMarket": "invalid"},
                        {**params, "searxng.defaultLanguage": "other"}):
            render(APPS, invalid)

    def test_provider(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            settings, key, output = (folder / part for part in ("settings", "input", "output"))
            settings.write_text("engines: [{name: bing}, {name: braveapi}]")
            for bad in ("", "X" * 15, "X" * 513, "X" * 20 + "\n", "X" * 10 + " " + "X" * 10):
                key.write_text(bad)
                with self.assertRaises(SystemExit):
                    materialize(settings, key, output)
                self.assertFalse(output.exists())
            key.write_text("X" * 32)
            materialize(settings, key, output)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            bing, brave = yaml.safe_load(output.read_text())["engines"]
            self.assertNotIn("api_key", bing)
            self.assertTrue(brave["api_key"] == key.read_text())

    def test_credentials(self):
        with tempfile.TemporaryDirectory() as work, patch.object(local, "create") as create:
            root = Path(work)
            local.credentials(root, "fixture")
            self.assertEqual(create.call_count, 4)
            self.assertEqual(len(list(root.iterdir())), 2)
            tokens = []
            for app, call in zip(APPS, create.call_args_list):
                path = root / (app + ".token")
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                token = path.read_bytes()
                tokens.append(token)
                digest = hashlib.sha256(b"Bearer " + token).hexdigest().encode()
                self.assertTrue(digest + b"\n" == local.base64.b64decode(call.kwargs["data"]["authorization.sha256"]))
                self.assertTrue(token not in str(create.call_args_list).encode())
            self.assertTrue(tokens[0] != tokens[1])


class Filter(unittest.IsolatedAsyncioTestCase):
    def test_connect(self):
        for host in ("127.0.0.1", "2130706433", "0x7f.0.0.1", "user@example.org", "[::1]", "cluster.svc"):
            with self.assertRaises(ValueError):
                connect.destination(f"CONNECT {host}:443 HTTP/1.0\r\n\r\n".encode(), None)
        line = b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n"
        self.assertEqual(connect.destination(line + b"\r\n", None), "example.org")
        for extra in (b"Host: example.org", b"Content-Length: 1", b"Transfer-Encoding: chunked"):
            with self.assertRaises(ValueError):
                connect.destination(line + extra + b"\r\n\r\n", None)
        with self.assertRaises(ValueError):
            connect.destination(line + b"\r\n", connect.ENGINES["bing"])

    def test_address(self):
        allowed = "93.184.216.34"
        for item in ("127.0.0.1", "192.168.3.4", "10.0.0.8", "172.20.1.1", "169.254.169.254", "168.63.129.16",
                     "100.100.100.200", "224.1.1.1", "0.0.0.0", "192.0.0.9", "8.8.8.8", "2002::1",
                     "64:ff9b::1", "fe80::1", "::ffff:7f00:1", "fc00::1"):
            with self.assertRaises(ValueError):
                connect.validate([allowed, item], (ipaddress.ip_network("8.8.8.0/24"),))
        self.assertEqual(connect.validate([allowed, "2606:4700:4700::1111"], ()), allowed)

    async def test_public_ipv4_without_aaaa(self):
        async def mock(_, __, family, **kwargs):
            if family == socket.AF_INET:
                return [(None, None, None, None, ("93.184.216.34", 443))]
            raise socket.gaierror(code, "No IPv6 address")

        with patch.object(asyncio.get_running_loop(), "getaddrinfo", mock):
            for code in (socket.EAI_NONAME, socket.EAI_NODATA):
                self.assertEqual(await connect.resolve("html.duckduckgo.com", ()), "93.184.216.34")
            for code in (socket.EAI_FAIL, socket.EAI_AGAIN):
                with self.assertRaises(socket.gaierror):
                    await connect.resolve("html.duckduckgo.com", ())

    async def test_no_partial_dns(self):
        async def mock(_, __, family, **kwargs):
            if family == socket.AF_INET:
                return [(None, None, None, None, ("93.184.216.34", 443))]
            raise socket.gaierror(socket.EAI_AGAIN, "DNS temporary failure")

        with patch.object(asyncio.get_running_loop(), "getaddrinfo", mock), self.assertRaises(socket.gaierror):
            await connect.resolve("example.org", ())

    async def test_sni(self):
        for host in ("example.org", "other.example.org", None):
            outbound = ssl.MemoryBIO()
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client.check_hostname = host is not None
            stream = client.wrap_bio(ssl.MemoryBIO(), outbound, server_hostname=host)
            with self.assertRaises(ssl.SSLWantReadError):
                stream.do_handshake()
            packet = outbound.read()
            reader = asyncio.StreamReader()
            reader.feed_data(packet)
            reader.feed_eof()
            if host == "example.org":
                self.assertEqual(await connect.client_hello(reader, "example.org"), packet)
            else:
                with self.assertRaises(ValueError):
                    await connect.client_hello(reader, "example.org")


if __name__ == "__main__":
    os.umask(0o077)
    raw = Path(sys.argv.pop(1)).read_bytes()
    if not __debug__ or hashlib.sha256(raw).hexdigest() != SCHEMA:
        raise SystemExit("Require assertions and pinned schema")
    definitions = json.loads(raw)["definitions"]
    for entry in definitions.values():
        if entry.get("format") == "int-or-string":
            entry["type"] = ["integer", "string"]
        if entry.get("properties"):
            entry.setdefault("additionalProperties", False)
    unittest.main()

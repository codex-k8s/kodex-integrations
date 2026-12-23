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
from unittest.mock import AsyncMock, Mock, patch

import jsonschema
import yaml

import connect
import local
from search.files.provider import materialize
from search.files import kodex_api as api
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


class Search(unittest.TestCase):
    def setUp(self):
        self.engines = {n: ["images" if n.endswith(" images") else "general"] for n in local.SEARCH_ENGINES}

    def run_search(self, args, responses):
        calls = []

        def fetch(q, lang, page, name, timeout):
            calls.append((q, lang, page, name, timeout))
            return responses[name]

        profile = api.plan({"format": "json", **args}, self.engines, "auto")
        body = api.search_page(*profile, self.engines, fetch)
        self.assertLessEqual(len(body), 16384)
        return json.loads(body), calls

    def test_exact_and_ordinary(self):
        cases = [
            ("Почему небо голубое?", "ru-RU", "Голубое небо над горами", "Почему небо темнеет"),
            ("how do solar panels work", "en", "Solar panels explained", "How elections work"),
            ("AB-001/23.X", "all", "AB 001 23 X", "AB-1/23.X"),
            ("ГОСТ 7.0.100-2018", "ru", "ГОСТ 7.0.100–2018", "ГОСТ 7.0.100-2017"),
            ("Паспорт AX_700-B", "ru-RU", "Паспорт AX700B", "Паспорт AX_700-C"),
            ("ZX-224-11", "en", "ZX-224-11", "ZX-224-11-X"),
            ("USB-C 3.2", "en", "USB C 3.2", "USB-C 3.1"),
            ("ГОСТ 7.0.100-2018", "ru", "ГОСТ 7 0 100 2018", "ГОСТ 7.01.00-2018"),
            ("AX700-12", "en", "AX-700/12", "AX-7001/2"),
            ("123 456 000", "all", "123-456-000", "456 123 000"),
        ]
        for q, lang, title, other in cases:
            with self.subTest(q=q):
                args = {"q": q, "language": lang, "pageno": "2", "engines": "bing,yandex"}
                rejected = {"engine": "bing", "url": "https://example.org/?q=" + q, "title": other}
                link = {"engine": "yandex", "url": "https://example.org/page", "title": title}
                result, calls = self.run_search(args, {"bing": ([rejected], None),
                                                       "yandex": ([dict(rejected, engine="yandex"), link], None)})
                self.assertEqual(result["results"], [link])
                self.assertEqual(result["search_status"], "MATCH")
                self.assertEqual([x["outcome"] for x in result["attempts"]], ["UNRELATED", "MATCH"])
                self.assertEqual([call[:4] for call in calls], [(q, lang, 2, n) for n in ("bing", "yandex")])
                self.assertTrue(all(0 < call[-1] <= 6 for call in calls))

    def test_spaced_identifiers_in_text_and_images(self):
        for suffix in ("", " images"):
            first, second = "bing" + suffix, "yandex" + suffix
            for query, wrong, right in (
                ("Паспорт 123 456 000", "Паспорт 456 123 000", "Паспорт 123-456-000"),
                ("Паспорт 123-456 000", "Паспорт 000 123-456", "Паспорт 123-456-000"),
                ("XR 007-12 A", "XR 007-12 B", "XR 007 12 A"),
                ("XR-007 12/A", "12/A XR-007", "XR-007.12/A"),
                ("XR 007 12 A", "XR 12 007 B", "XR-007.12/A"),
                ("XR 007 12 A", "XR 007 12 B", "XR00712A"),
                ("Схема 001 020 блока", "Схема 020 001 блока", "Схема 001020 блока"),
            ):
                with self.subTest(category=suffix, query=query, wrong=wrong):
                    args = {"q": query, "engines": first + "," + second}
                    page = "https://example.org/catalog"
                    rejected = {"engine": first, "title": wrong, "url": page, "img_src": page + ".jpg"}
                    match = dict(rejected, engine=second, title=right)
                    result, calls = self.run_search(args, {first: ([rejected], None), second: ([match], None)})
                    self.assertEqual([call[3] for call in calls], [first, second])
                    self.assertEqual(result["results"], [match])

    def test_paid_engine_requires_explicit_choice(self):
        profile = {"braveapi": ["general"]}
        args = {"q": "Горы", "format": "json"}
        with self.assertRaisesRegex(ValueError, "explicit"):
            api.plan(args, profile, "auto")
        self.assertEqual(api.plan(dict(args, engines="braveapi"), profile, "auto")[-1], ["braveapi"])

    def test_identifier_boundaries_and_filenames(self):
        for suffix in ("", " images"):
            first, second = "bing" + suffix, "yandex" + suffix
            query = "AB-001/23.X"
            args = {"q": query, "engines": first + "," + second}
            page = "https://example.org/catalog"
            wrong = {"engine": first, "title": "AB-0012/3.X", "url": page, "img_src": page + ".jpg"}
            right = dict(wrong, engine=second, title="AB 001 23 X")
            for key, extension in (("url", ".html"), ("img_src", ".JPG")):
                with self.subTest(category=suffix or "general", field=key):
                    image = dict(right, title="Photo")
                    image[key] = page + "/AB%2D001/23.X" + extension
                    others = [dict(wrong, title="AB 0012 3 X"), dict(wrong, title="AB-001/23.X7")]
                    for name in ("AB-0012-3.X", "AB-001-23.X-extra"):
                        other = dict(wrong, title="Photo")
                        other[key] = page + "/" + name + extension + "?q=" + query
                        others.append(other)
                    result, calls = self.run_search(args, {first: ([wrong, *others], None),
                                                           second: ([right, image], None)})
                    self.assertEqual([call[3] for call in calls], [first, second])
                    self.assertEqual([a["outcome"] for a in result["attempts"]], ["UNRELATED", "MATCH"])
                    self.assertEqual(result["search_status"], "MATCH")
                    self.assertEqual(result["results"], [right, image])

    def test_images(self):
        args = {"q": "Лесная сова", "engines": "bing images"}
        row = {"engine": "yandex images", "title": args["q"], "url": "https://example.org/article"}
        image = dict(row, img_src="https://example.org/photo.jpg")
        for failure, rows in [("timeout", []), (None, [dict(row, engine="bing images")]),
                              (None, [dict(image, engine="bing images", title="Сосновый лес")])]:
            result, calls = self.run_search(args, {"bing images": (rows, failure), "yandex images": ([row, image], None)})
            self.assertEqual(result["results"], [image])
            self.assertEqual(result["search_status"], "PARTIAL" if failure else "MATCH")
            self.assertEqual(result["unresponsive_engines"], [["bing images", "timeout"]] if failure else [])
            self.assertEqual([c[3] for c in calls], ["bing images", "yandex images"])
            self.assertEqual({a["category"] for a in result["attempts"]}, {"images"})

    def test_absence_partial_and_outage(self):
        for errors, status in [([None, None, None], "NO_MATCH"),
                               (["proxy error", "timeout", None], "PARTIAL"),
                               (["CAPTCHA", "timeout", "NEVER"], "UNAVAILABLE")]:
            responses = {name: ([], error) for name, error in zip(api.WEB, errors)}
            result, calls = self.run_search({"q": "How does photosynthesis work?"}, responses)
            self.assertEqual(result["search_status"], status)
            self.assertEqual(result["results"], [])
            self.assertEqual([c[3] for c in calls], ["bing", "duckduckgo", "yandex"])
            self.assertNotIn("NEVER", str(result))
            self.assertNotIn("photosynthesis", str(result["attempts"]))

    def test_language_and_profile(self):
        self.assertEqual(api.plan({"q": "Сова", "format": "json"}, self.engines, "auto")[1:],
                         ("ru-RU", 1, "general", ["yandex", "bing", "duckduckgo"]))
        args = {"q": "!!g !bi :en XX-001", "format": "json", "engines": "bing"}
        self.assertEqual(api.plan(args, {"bing": [], "braveapi": []}, "ru-RU"),
                         (args["q"], "ru-RU", 1, "general", ["bing"]))
        for invalid in [{"engines": "reader"}, {"engines": "bing,yandex images"}, {"q": " "},
                        {"language": "fr"}, {"pageno": "0"}, {"timeout_limit": "50"}, {"format": "html"}]:
            with self.assertRaises(ValueError):
                api.plan({**args, **invalid}, self.engines, "auto")

    def test_no_retry_after_success_and_deadline(self):
        good = {"engine": "bing", "url": "https://example.org/a", "title": "rainbow"}
        result, calls = self.run_search({"q": "rainbow"}, {"bing": ([good], None)})
        self.assertEqual(result["results"], [good])
        self.assertEqual(len(calls), 1)
        with patch.object(api, "monotonic", side_effect=[0, 0, api.BUDGET + 1, api.BUDGET + 1]):
            result, calls = self.run_search({"q": "rainbow"}, {"bing": ([], "timeout")})
        self.assertEqual(result["search_status"], "UNAVAILABLE")
        self.assertEqual(len(calls), 1)

    def test_fixed_proxy_source(self):
        with tempfile.TemporaryDirectory() as work:
            target = local.proxy_source(Path(work))
            self.assertEqual(target.read_bytes(), (local.HERE / "connect.py").read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(FileExistsError):
                local.proxy_source(Path(work))

    def test_profile_and_destinations(self):
        images = {name: name for name in ("edge", *APPS)}
        profile = local.values(images, images)["searxng"]["engines"]
        allowed = set().union(*(connect.ENGINES[name] for name in profile))
        self.assertEqual(allowed, {"www.bing.com", "yandex.ru", "html.duckduckgo.com"})
        for host in allowed | {"www.bing.com.example.org", "example.org", "lite.duckduckgo.com", "yandex.com"}:
            packet = f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode()
            if host in allowed:
                self.assertEqual(connect.destination(packet, allowed), host)
            else:
                with self.assertRaises(ValueError):
                    connect.destination(packet, allowed)
        with patch.object(local, "command", return_value="192.0.2.15") as command:
            local.proxy("searxng", "test", ["192.0.2.10"], [])
            self.assertEqual(command.call_args_list[0].args[0][-1], ",".join(profile))



class Filter(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_search_error(self):
        for host, status, failure in (("other.test", "403 Forbidden", None),
                                      ("www.bing.com", "502 Bad Gateway", socket.gaierror()),
                                      ("www.bing.com", "504 Gateway Timeout", TimeoutError())):
            reader = asyncio.StreamReader()
            reader.feed_data(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            writer = Mock(drain=AsyncMock())
            with patch.object(connect, "resolve", side_effect=failure) as resolve:
                await connect.tunnel(reader, writer, connect.ENGINES["bing"], ())
                if failure is None:
                    resolve.assert_not_called()
            writer.write.assert_called_once_with(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n".encode())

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

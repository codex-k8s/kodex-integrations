"""Запуск отрендеренных приложений и HAProxy в локальном Docker без внешней сети."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tarfile
import tempfile

import yaml
import jsonschema

from test import APPS, render, verify_parameters

HERE = Path(__file__).parent
IMAGES = {
    "edge": "haproxy@sha256:66e25cc9a8332635f4e897f7f4b1e5622c25f09f0ee23cddc6ce9bdb3a24772a",
    "searxng": "searxng/searxng@sha256:2c7656ab9a5f6d50783c9345174d126c070de859ac784045b603b90db7effcd0",
    "crawl4ai": "unclecode/crawl4ai@sha256:4603d7c4d69769673dfa1214fa9abbcac2a874d4d9af07d784782af528b65c68",
}
PYTHON = "python@sha256:516b51cb9db2ef061e465c803e50f64361b82cefd91e525b889b967b83e83527"
MANIFEST = "14bcdc57464635d7e1467753eb540e438b3f7b21b0423c8b69fa6dbf4f40658f"


def python_runtime(cache, root):
    """Только CPython и Python-зависимости из официального linux/amd64 Crawl4AI 0.9.6."""
    manifest = (cache / "manifest.json").read_bytes()
    assert hashlib.sha256(manifest).hexdigest() == MANIFEST
    size = 0
    for index in (2, 3, 18, 20):
        layer = json.loads(manifest)["layers"][index]
        digest = layer["digest"].removeprefix("sha256:")
        with (cache / digest).open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r|gz") as archive:
                for member in archive:
                    if not member.name.startswith("usr/local/") or "/.wh." in member.name:
                        continue
                    size += member.size
                    if size > 1536 * 1024**2:
                        raise ValueError("Python runtime too large")
                    archive.extract(member, root, filter="data")
    return root / "usr/local"


def tls(directory, name, extra_host=None):
    """Сертификаты существуют только внутри приватного временного каталога теста."""
    directory.mkdir()
    names = "DNS:" + name + (",DNS:" + extra_host if extra_host else "")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=" + name, "-addext", "subjectAltName=" + names,
                    "-keyout", "key", "-out", "cert"], cwd=directory, check=True, capture_output=True)
    (directory / "tls.pem").write_bytes((directory / "cert").read_bytes() + (directory / "key").read_bytes())


def mount(source, destination):
    return ["--mount", f"type=bind,src={source},dst={destination},readonly"]


@contextmanager
def container(docker, spec, network, options, image):
    uid = spec["securityContext"]["runAsUser"]
    command = spec.get("command", [])
    args = [*docker, "run", "--pull=never", "--rm", "-d", "--network=" + network,
            "--read-only", "--no-healthcheck", "--security-opt=no-new-privileges", "--cap-drop=ALL", "--log-driver=none",
            "--pids-limit=150", "--memory=128m" if spec["name"] == "edge" else "--memory=1g",
            "--cpus=1", "--user", f"{uid}:{uid}", *options]
    if command:
        args += ["--entrypoint", command[0]]
    args += [image, *command[1:]]
    env = {"PATH": os.environ["PATH"]}
    if spec["name"] == "searxng":
        env["SEARXNG_SECRET"] = secrets.token_hex(32)
    cid = subprocess.check_output(args, env=env, text=True, timeout=30).strip()
    try:
        yield cid
    finally:
        subprocess.run([*docker, "stop", "-t", "2", cid], stdout=subprocess.DEVNULL, timeout=10)


def requests(app, engine):
    """Сверяем операции опубликованного пакета и допустимость тестовых входов."""
    source = (HERE.parent / app / "openapi.yaml").read_bytes()
    contract = yaml.safe_load(source)
    spec = json.loads((HERE.parent / app / "package.json").read_text())["spec"]
    origin = app + ".kodex-integrations.svc"
    assert contract["servers"] == [{"url": "https://" + origin}]
    examples = {
        "/search": {"query": {"q": "fixture", "language": "ru-RU", "engines": engine, "format": "json"}},
        "/md": {"query": {"url": "https://article.test/fixture?a=1&b=x%2By", "f": "raw"}},
        "POST /md": {"body": {"url": "https://article.test/fixture", "f": "raw"}},
    }
    operations = {}
    for capability in spec["capabilities"]:
        operation = capability["openapi"]
        path, method = operation["path"], operation["method"]
        assert operation["sourceDigest"] == hashlib.sha256(source).hexdigest()
        assert operation["serverOrigin"] == "https://" + origin and operation["authScheme"] == "BEARER"
        assert contract["paths"][path][method.lower()]["operationId"] == operation["operationId"]
        key = path if method == "GET" else method + " " + path
        example = examples.get(key, {})
        assert capability["risk"] == ("READ" if method == "GET" else "WRITE")
        assert capability["approvalPolicy"] == ("NONE" if method == "GET" else "HUMAN_EACH_EFFECT")
        assert (spec["healthCheck"]["operation"] == capability["operation"]) == (not example)
        jsonschema.validate(example, operation["inputSchema"])
        limit = capability["outputFields"][0]["maximumLength"]
        operations[key] = {"path": path, "method": method, "input": example, "limit": limit}
    assert len(operations) == len(spec["capabilities"]) == sum(len(v) for v in contract["paths"].values())
    return origin, operations


def smoke(root, app, cache, engine, reader, scenario):
    values = {"edgeImage": "docker.io/library/" + IMAGES["edge"], app + ".image": IMAGES[app],
              "searxng.contactURL": "https://operator.test/contact"}
    if engine == "bing":
        values.update({"searxng.engines": "{bing}", "searxng.contactURL": ""})
        if scenario == "fallback":
            values["searxng.engines"] = "{bing,bing images,yandex,yandex images}"
        if scenario == "captcha":
            values.update({"searxng.defaultLanguage": "en-US", "searxng.bingMarket": "en-GB"})
    elif engine == "braveapi":
        values.update({"searxng.engines": "{braveapi}", "searxng.braveSecret": "fake-key", "searxng.contactURL": ""})
    if reader:
        values["crawl4ai.image"] = reader
    docs = {doc["kind"]: doc for doc in render([app], values=values)}
    edge, worker = docs["Deployment"]["spec"]["template"]["spec"]["containers"]
    assert worker["image"] == values[app + ".image"] and edge["image"] == values["edgeImage"]
    search = app == "searxng"
    config = root / "config"
    config.mkdir()
    for name, body in docs["ConfigMap"]["data"].items():
        (config / name).write_text(body.replace("192.0.2.10:3128", "127.0.0.1:3128"))
    origin, operations = requests(app, engine)
    tls(root / "edge", origin)
    hosts = {"bing": "www.bing.com", "braveapi": "api.search.brave.com", "wikipedia": "ru.wikipedia.org"}
    tls(root / "origin", hosts[engine] if search else "article.test", "yandex.ru" if scenario == "fallback" else None)
    if search and engine == "braveapi":
        # Только фиктивные данные автономной проверки, внешние реквизиты не используются.
        from search.files.provider import materialize
        fake = root / "fake"
        fake.write_text("synthetic-value-for-isolated-probe")
        settings = config / "settings.yml"
        materialize(settings, fake, settings)
        fake.unlink()
    for script in ("probe.py", "connect.py", "probe_search.py"):
        (root / "origin" / script).write_bytes((HERE / script).read_bytes())
    auth = "Bearer " + secrets.token_hex(32)
    (root / "edge/authorization.sha256").write_text(hashlib.sha256(auth.encode()).hexdigest() + "\n")
    for path in root.glob("*/*"):
        # Внешний каталог с режимом 0700. Внутренние файлы читаются разными UID контейнеров.
        path.chmod(0o644)
    for path in root.iterdir():
        path.chmod(0o755)
    options = ["--add-host", origin + ":127.0.0.1", *mount(config, "/etc/searxng" if search else "/etc/reader"),
               *mount(root / "origin", "/mock"), *mount(root / "edge/cert", "/edge.crt"),
               "-e", "SSL_CERT_FILE=/mock/cert", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777"]
    for entry in worker["env"]:
        key = entry["name"]
        value = "127.0.0.1" if key == "PROXY_IPV4" else entry.get("value")
        options.extend(["-e", key if value is None else key + "=" + value])
    image = values[app + ".image"]
    if search:
        for entry in worker["volumeMounts"]:
            if "subPath" in entry:
                assert entry["readOnly"] and entry["name"] == "config"
                options.extend(mount(config / entry["subPath"], entry["mountPath"]))
        options.extend(["--tmpfs", "/var/cache/searxng:rw,nosuid,nodev,size=200m,uid=977,gid=977,mode=0770"])
    elif cache:
        options.extend(mount(python_runtime(cache, root / "runtime"), "/usr/local"))
        image = PYTHON
    docker = ["docker", "--config", str(root), "--host", "unix:///var/run/docker.sock"]
    sidecar = [*mount(config, "/etc/api"), *mount(root / "edge", "/run/edge")]
    with container(docker, worker, "none", options, image) as cid:
        with container(docker, edge, "container:" + cid, sidecar, IMAGES["edge"]):
            interpreter = "/usr/local/searxng/.venv/bin/python" if search else "python"
            payload = json.dumps([auth, origin, operations, scenario]) + "\n"
            subprocess.run([*docker, "exec", "-i", cid, interpreter, "-B", "/mock/probe.py"],
                           input=payload, text=True, timeout=65, check=True)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", choices=APPS)
    parser.add_argument("--crawl-layers", type=Path)
    parser.add_argument("--engine", choices=["wikipedia", "bing", "braveapi"], default="bing")
    parser.add_argument("--reader", help="Local reader image pinned by digest")
    args = parser.parse_args()
    verify_parameters()
    for name in [args.app] if args.app else APPS:
        scenarios = ["normal"]
        if name == "searxng" and args.engine == "bing":
            # Ошибка движка приостанавливает следующие запросы, поэтому проверки запускаются раздельно.
            scenarios = ["captcha", "quota", "unknown", "redirect", "fallback"]
        for scenario in scenarios:
            with tempfile.TemporaryDirectory() as work:
                smoke(Path(work), name, args.crawl_layers, args.engine, args.reader, scenario)
                print(name, scenario, "PASS", "(Python layers only)" if name == "crawl4ai" and args.crawl_layers
                      else "(full image)", flush=True)

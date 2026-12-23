"""Одноразовая операторская подготовка managed-профиля в локальном k3d-kodex."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

from connect import ENGINES
from prepare import DOCKER
from smoke import APPS, PYTHON

HERE = Path(__file__).resolve().parent
CONTEXT = "k3d-kodex"
NS = "kodex-integrations"
SYSTEM = "kodex-system"
KUBE = ["kubectl", "--context", CONTEXT]
HELM = ["helm", "--kube-context", CONTEXT, "--namespace", NS]
SOCKET = "/run/k3s/containerd/containerd.sock"
LABEL = "integrations.kodex.io/installation"
SEARCH_ENGINES = ("bing", "bing images", "yandex", "yandex images", "duckduckgo")


def command(args, *, payload=None, stream=None, timeout=60):
    """Не публикуем stdout/stderr и аргументы при ошибках работы с Kubernetes Secret."""
    result = subprocess.run(args, input=payload, stdin=stream, capture_output=True, timeout=timeout)
    if result.returncode:
        raise SystemExit(f"{args[0]} failed (exit {result.returncode})")
    return result.stdout.decode().strip()


def inventory():
    if command([*KUBE, "config", "current-context"]) != CONTEXT:
        raise SystemExit("Local k3d-kodex context required")
    nodes = json.loads(command([*KUBE, "get", "nodes", "-o", "json"]))["items"]
    docker_nodes = command([*DOCKER, "ps", "--filter", "label=k3d.cluster=kodex", "--format", "{{.Names}}"])
    running = {n for n in docker_nodes.splitlines() if re.fullmatch("k3d-kodex-(server|agent)-[0-9]+", n)}
    if not running or {node["metadata"]["name"] for node in nodes} != running:
        raise SystemExit("Docker and Kubernetes node inventories differ")
    clients = []
    for node in nodes:
        info = node["status"]["nodeInfo"]
        if (info["operatingSystem"], info["architecture"]) != ("linux", "amd64"):
            raise SystemExit("Unsupported k3d architecture")
        name = node["metadata"]["name"]
        address = command([*DOCKER, "inspect", "--format",
                           '{{(index .NetworkSettings.Networks "k3d-kodex").IPAddress}}', name])
        if address not in [a["address"] for a in node["status"]["addresses"] if a["type"] == "InternalIP"]:
            raise SystemExit("Unexpected k3d node address")
        clients.append(str(ipaddress.IPv4Address(address)))
    command([*KUBE, "-n", SYSTEM, "get", "serviceaccount", "control-plane", "-o", "name"])
    return sorted(running), sorted(clients)


def import_images(nodes, cache):
    artifacts = json.loads((cache / "images.json").read_text())
    repositories = {"edge": "docker.io/library/haproxy", "searxng": "docker.io/searxng/searxng",
                    "crawl4ai": "registry.local.kodex/integrations/crawl4ai"}
    images = {}
    for app, repository in repositories.items():
        artifact = artifacts[app]
        reference = artifact["reference"]
        if not re.fullmatch(re.escape(repository) + "@sha256:[a-f0-9]{64}", reference):
            raise SystemExit("Unexpected repository")
        print("Importing", reference, flush=True)
        with (cache / (app + ".tar")).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != artifact["sha256"]:
                raise SystemExit("OCI archive checksum mismatch")
            for node in nodes:
                stream.seek(0)
                ctr = [*DOCKER, "exec", "-i", node, "ctr", "--address", SOCKET, "-n", "k8s.io", "images"]
                command([*ctr, "import", "--platform", "linux/amd64", "--base-name", repository, "--digests",
                         "--label", "io.cri-containerd.image=managed", "--label", "io.cri-containerd.pinned=pinned",
                         "-"], stream=stream, timeout=300)
                if not command([*ctr, "list", "--quiet", "name==" + reference]):
                    command([*ctr, "tag", "--local", artifact["tag"], reference])
                if reference not in command([*ctr, "check", "--quiet", "name==" + reference]).splitlines():
                    raise SystemExit("Missing exact image digest on " + node)
                for _ in range(10):
                    try:
                        record = json.loads(command([*DOCKER, "exec", node, "crictl", "--runtime-endpoint",
                                                     "unix://" + SOCKET, "inspecti", reference]))
                        if reference in record["status"]["repoDigests"] and record["status"]["pinned"]:
                            break
                    except SystemExit:
                        pass
                    time.sleep(1)
                else:
                    raise SystemExit("CRI digest not ready on " + node)
        images[app] = reference
    return images


def proxy_source(state):
    """Фиксируем код для перезапуска Docker даже при закрытом checkout или его удалении."""
    target = state / "connect.py"
    with target.open("xb") as stream:
        stream.write((HERE / "connect.py").read_bytes())
    # Только скрипт без реквизитов. Каталог остаётся 0700, файл монтируется отдельно для UID 10001.
    target.chmod(0o644)
    return target


def proxy(app, uid, clients, deny, engines=SEARCH_ENGINES, *, source=None):
    """У разных ролей разные контейнеры, IP и списки доменов. Публикации портов нет."""
    name = "kodex-search-" + app + "-" + uid
    source = source or HERE / "connect.py"
    if app not in APPS or not engines or any(name not in ENGINES for name in engines):
        raise ValueError("Invalid application or search engines")
    mode = ",".join(engines) if app == "searxng" else "reader"
    command([*DOCKER, "run", "--pull=never", "-d", "--name", name, "--label", LABEL + "=" + uid,
             "--network", CONTEXT, "--read-only", "--security-opt=no-new-privileges", "--cap-drop=ALL",
             "--log-driver=none", "--user", "10001:10001", "--memory=96m", "--pids-limit=32",
             "--cpus=0.5", "--restart", "unless-stopped",
             "--mount", f"type=bind,src={source},dst=/connect.py,readonly",
             PYTHON, "python", "-IB", "/connect.py", ",".join(clients), mode, *deny])
    for _ in range(15):
        try:
            command([*DOCKER, "exec", name, "python", "-IBc",
                     'import socket; socket.create_connection(("127.0.0.1",3128),1).close()'])
            break
        except SystemExit:
            time.sleep(1)
    else:
        raise SystemExit("Proxy not ready: " + name)
    return str(ipaddress.IPv4Address(command([*DOCKER, "inspect", "--format",
                                             '{{(index .NetworkSettings.Networks "k3d-kodex").IPAddress}}', name])))


def create(kind, name, uid, namespace=NS, *, labels=None, **fields):
    metadata = {"name": name, "labels": {LABEL: uid, **(labels or {})}}
    if namespace:
        metadata["namespace"] = namespace
    doc = {"apiVersion": "networking.k8s.io/v1" if kind == "NetworkPolicy" else "v1",
           "kind": kind, "metadata": metadata, **fields}
    print("Creating", kind, name, flush=True)
    command([*KUBE, "create", "-f", "-"], payload=json.dumps(doc).encode())


def secret(name, uid, data):
    create("Secret", name, uid, immutable=True,
           data={k: base64.b64encode(v).decode() for k, v in data.items()})


def credentials(state, uid):
    """Закрытые ключи выдаются только TLS-контейнерам. Установщик не сохраняет ключ CA."""
    with tempfile.TemporaryDirectory(dir=state) as root:
        ca = Path(root) / "ca"
        key = Path(root) / "key"
        command(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "90",
                 "-subj", "/CN=Kodex local search " + uid, "-keyout", key, "-out", ca,
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        for app in APPS:
            host = app + "." + NS + ".svc"
            csr, leaf, pem = [Path(root) / (app + suffix) for suffix in (".csr", ".key", ".crt")]
            command(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + host,
                     "-keyout", leaf, "-out", csr])
            command(["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", key, "-days", "89",
                     "-out", pem, "-extfile", "/dev/stdin"],
                    payload=("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                             "subjectAltName=DNS:" + host + "\n").encode())
            command(["openssl", "verify", "-CAfile", ca, "-purpose", "sslserver", "-verify_hostname", host, pem])
            token = secrets.token_urlsafe(32).encode()
            with (state / (app + ".token")).open("xb") as target:
                target.write(token)
            secret(app + "-edge", uid, {"tls.pem": pem.read_bytes() + leaf.read_bytes(),
                                         "authorization.sha256": hashlib.sha256(b"Bearer " + token).hexdigest().encode() + b"\n"})
        secret("searxng-server", uid, {"secret-key": secrets.token_hex(32).encode()})
        create("ConfigMap", "search-integrations-ca", uid, SYSTEM, data={"ca.crt": ca.read_text()}, immutable=True)


def values(images, proxies):
    return {"gatewayNamespace": SYSTEM, "managed": True, "edgeImage": images["edge"],
            "proxyIPv4": proxies["searxng"],
            "searxng": {"enabled": True, "image": images["searxng"], "engines": list(SEARCH_ENGINES),
                        "serverSecret": "searxng-server", "edgeSecret": "searxng-edge"},
            "crawl4ai": {"enabled": True, "image": images["crawl4ai"], "proxyIPv4": proxies["crawl4ai"],
                         "edgeSecret": "crawl4ai-edge"}}


def install(cache, state, deny):
    nodes, clients = inventory()
    if state.exists() or command([*KUBE, "get", "namespace", NS, "--ignore-not-found", "-o", "name"]):
        raise SystemExit("New state directory and unused namespace required")
    if command([*KUBE, "-n", SYSTEM, "get", "configmap", "search-integrations-ca", "--ignore-not-found", "-o", "name"]):
        raise SystemExit("Existing CA, refusing to replace")
    images = import_images(nodes, cache)
    state.mkdir(mode=0o700)
    uid = secrets.token_hex(8)
    (state / "installation").write_text(uid)
    create("Namespace", NS, uid, None, labels={"integrations.kodex.io/managed": "search",
                                              "pod-security.kubernetes.io/enforce": "restricted"})
    create("NetworkPolicy", "search-default-deny", uid,
           spec={"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})
    source = proxy_source(state)
    proxies = {app: proxy(app, uid, clients, deny, source=source) for app in APPS}
    credentials(state, uid)
    path = state / "values.json"
    path.write_text(json.dumps(values(images, proxies)))
    print("Installing Helm release", flush=True)
    command([*HELM, "install", "search", HERE / "search", "-f", path, "--wait", "--timeout", "3m"], timeout=210)
    for app in APPS:
        replicas = command([*KUBE, "-n", NS, "get", "deployment", app, "-o", "jsonpath={.spec.replicas}"])
        if replicas != "0":
            raise SystemExit("Unexpected initial deployment scale")
    print("Managed deployments installed at zero replicas")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["install"])
    parser.add_argument("cache", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--deny", action="append", default=[], type=ipaddress.ip_network)
    args = parser.parse_args()
    if not args.state.is_absolute() or args.state.resolve().is_relative_to(HERE.parent):
        raise SystemExit("Use an absolute private state path outside the repository")
    install(args.cache, args.state, [str(item) for item in args.deny])

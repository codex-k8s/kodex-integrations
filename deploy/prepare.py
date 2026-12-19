"""Подготовить OCI-архивы linux/amd64, не обращаясь к кластеру и реестру."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

from build_reader import READER
from smoke import IMAGES

DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def archive(root, name, image):
    """Выбираем ровно один платформенный манифест из подтверждённого Docker digest."""
    repository, digest = image.split("@")
    if repository == "haproxy":
        repository = "docker.io/library/haproxy"
    elif repository == "searxng/searxng":
        repository = "docker.io/searxng/searxng"
    observed = subprocess.check_output([*DOCKER, "image", "inspect", image, "--format", "{{.Id}}"], text=True)
    if observed.strip() != digest:
        raise ValueError("Docker digest mismatch")
    with tempfile.TemporaryFile(dir=root) as raw:
        subprocess.run([*DOCKER, "image", "save", "--platform", "linux/amd64", image], stdout=raw, check=True)
        raw.seek(0)
        with tarfile.open(fileobj=raw) as src, tarfile.open(root / (name + ".tar"), "x") as dest:
            def add(path, data):
                info = tarfile.TarInfo(path)
                info.size = len(data)
                dest.addfile(info, io.BytesIO(data))

            def blob(record):
                algorithm, value = record["digest"].split(":")
                if algorithm != "sha256" or not re.fullmatch("[a-f0-9]{64}", value):
                    raise ValueError("Unexpected OCI descriptor")
                path = "blobs/sha256/" + value
                data = src.extractfile(path).read()
                if len(data) != record["size"] or hashlib.sha256(data).hexdigest() != value:
                    raise ValueError("OCI payload mismatch")
                add(path, data)
                return data

            index = json.load(src.extractfile("index.json"))
            records = [d for d in index["manifests"] if d.get("platform") == {"architecture": "amd64", "os": "linux"}
                       or d["digest"] == digest]
            manifest, = records
            body = json.loads(blob(manifest))
            config = json.loads(blob(body["config"]))
            if (config["os"], config["architecture"]) != ("linux", "amd64"):
                raise ValueError("Unsupported platform")
            for layer in body["layers"]:
                blob(layer)
            tag = repository + ":search-" + manifest["digest"][7:23]
            manifest["annotations"] = {"io.containerd.image.name": tag, "org.opencontainers.image.ref.name": tag}
            index["manifests"] = [manifest]
            add("index.json", json.dumps(index).encode())
            add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    path = root / (name + ".tar")
    with path.open("rb") as stream:
        return {"sha256": hashlib.file_digest(stream, "sha256").hexdigest(), "tag": tag,
                "reference": repository + "@" + manifest["digest"]}


if __name__ == "__main__":
    os.umask(0o077)
    root, reader = Path(sys.argv[1]), sys.argv[2]
    if not re.fullmatch(re.escape(READER) + "@sha256:[0-9a-f]{64}", reader):
        raise SystemExit("Pass the local reader image digest")
    root.mkdir(mode=0o700)
    artifacts = {}
    for key, image in dict(IMAGES, crawl4ai=reader).items():
        artifacts[key] = archive(root, key, image)
        print(key, artifacts[key]["reference"], flush=True)
    (root / "images.json").write_text(json.dumps(artifacts))

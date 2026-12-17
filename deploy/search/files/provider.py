"""Материализация конфигурации только в памяти Pod перед запуском поиска."""

import os
from pathlib import Path
import re
import yaml


def materialize(source, credential, target):
    config = yaml.safe_load(source.read_text())
    provider, = [entry for entry in config["engines"] if entry["name"] == "braveapi"]
    key = credential.read_text()
    if not re.fullmatch(r"[!-~]{16,512}", key):
        raise SystemExit("Invalid Brave API credential")
    provider["api_key"] = key
    target.write_text(yaml.safe_dump(config))


if __name__ == "__main__":
    os.umask(0o077)
    materialize(Path("/etc/api/settings.yml"), Path("/run/provider/api-key"), Path("/etc/searxng/settings.yml"))

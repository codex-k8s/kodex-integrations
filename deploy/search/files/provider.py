"""Материализация конфигурации только в памяти Pod перед запуском поиска."""

import os
from pathlib import Path
import re
import yaml

os.umask(0o077)
config = yaml.safe_load(Path("/etc/api/settings.yml").read_text())
provider, = [entry for entry in config["engines"] if entry["name"] == "braveapi"]
key = Path("/run/provider/api-key").read_text()
if not re.fullmatch(r"[!-~]{16,512}", key):
    raise SystemExit("Invalid Brave API credential")
provider["api_key"] = key
target = Path("/etc/searxng/settings.yml")
target.write_text(yaml.safe_dump(config))

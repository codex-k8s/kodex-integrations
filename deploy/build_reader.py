"""Локальная сборка профиля чтения без браузера из проверенных Python-слоёв."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from smoke import PYTHON, python_runtime

BASE = "python:3.14-slim-bookworm"
READER = "registry.local.kodex/integrations/crawl4ai"


def build(cache):
    """Фиксируем базовую ОС и заменяем весь Python, включая его библиотеки и Gunicorn."""
    if not __debug__:
        raise SystemExit("Digest verification requires assertions")
    digest = subprocess.check_output(["docker", "image", "inspect", BASE, "--format", "{{.Id}}"], text=True).strip()
    if digest != PYTHON.split("@")[1]:
        raise SystemExit("Debian base image digest mismatch")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        python_runtime(cache, root)
        (root / "Dockerfile").write_text(f"""FROM {PYTHON}
RUN rm -rf /usr/local
COPY usr/local /usr/local
RUN ldconfig
USER 10002:10002
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
CMD ["gunicorn", "--chdir", "/etc/reader", "--bind", "127.0.0.1:11235", "reader:application"]
""")
        subprocess.run(["docker", "build", "--network=none", "--pull=false", "--provenance=false",
                        "--build-arg", "SOURCE_DATE_EPOCH=0", "-t", READER + ":0.9.6", work], check=True)
    reference = subprocess.check_output(["docker", "image", "inspect", READER + ":0.9.6",
                                         "--format", "{{.Id}}"], text=True).strip()
    return READER + "@" + reference


if __name__ == "__main__":
    os.umask(0o022)
    print(build(Path(sys.argv[1])))

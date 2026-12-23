"""Ограниченный профиль Crawl4AI. Одна статическая HTML-страница с проверкой каждого перехода."""

import http.client
import json
import os
import re
import socket
import ssl
import time
import zlib
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

from crawl4ai.markdown_generation_strategy import DefaultMarkdownGenerator


MAX_RESPONSE = 16 * 1024
MAX_IMAGES = 50
MAX_PUBLIC_URL = 320
MAX_HTML = 10 * 1024 * 1024
MAX_COMPRESSED = MAX_HTML + 65536
MAX_READ_RESPONSE = 20 * 1024
MAX_REDIRECTS = 3
ORIGINAL_FIELDS = ("data-full", "data-full-src", "data-large", "data-large-image", "data-large_image",
                   "data-zoom-image", "data-original", "data-original-src")
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
OPAQUE = re.compile(r"[a-zA-Z0-9_-]{24,}|[0-9]{10,}")
IMAGE_FILE = re.compile(r"\.(?:jpe?g|png|webp|avif|gif)$", re.I)
DECORATION = re.compile(
    r"(?:^|[._/-])(?:logo|icons?|favicon|sprite|social|share|basket|cart|rub|search|button|btn|spinner|"
    r"placeholder|blank|spacer|loading|transparent|dummy|no[-_]?image|no[-_]?photo|pixel|facebook|instagram|twitter|telegram|whatsapp|viber|youtube|vk|tg|yt)(?:[._/-]|$)", re.I,
)
UUID4 = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", re.I)
BITRIX = re.compile(
    r"/upload/(?:iblock/[a-z0-9]{3}|resize_cache/iblock/[a-z0-9]{3}/[1-9][0-9]{0,4}_[1-9][0-9]{0,4}_[012])/"
    r"[a-z0-9]{32}"
)
# Реквизиты и подписи исключаем до проверки допустимого имени файла или карточки.
PRIVATE = re.compile(
    r"token|secret|passw|passwd|authorization|signature|credential|bearer|cookie|(?:api|access)[-_ ]?key|"
    r"парол|секрет|токен|(?:^|[-_./ ])sk-|gh[pousr]_|private|kubeconfig|\.env|\.ssh|\.netrc|\.pem|\.key|\.p12|id_rsa|id_ed25519|\.npmrc|"
    r"sign(?:ed)?(?:[-_/]|$)|(?:^|[-_./])(?:sig|auth|key|session|jwt|expires|policy)(?:[-_./]|$)|"
    r"^s--", re.I,
)


def product_slug(segment):
    """Длинная подпись карточки из слов в транслите и коротких кодов модели."""
    words = segment.removesuffix(".html").removesuffix(".htm").split("-")
    return (len(words) >= 3 and all(re.fullmatch(r"[a-z]{1,20}|[A-Za-z0-9]{1,8}", word) for word in words)
            and sum(bool(re.fullmatch(r"[a-z]{3,20}", word) and re.search("[aeiouy]", word)) for word in words) >= 2)


def public_url(base, raw, *, image=False):
    """Только HTTPS без параметров и фрагмента. Не обрезаем подпись и не загружаем ресурс."""
    if not isinstance(raw, str) or not 1 <= len(raw) <= MAX_PUBLIC_URL or raw.startswith("///"):
        return None
    if image and "?" in raw:
        # Единственное исключение — цифровая версия файла. Любой другой запрос отклоняем целиком.
        raw, _, version = raw.partition("?")
        if not raw or not re.fullmatch(r"v=[0-9]{1,16}", version):
            return None
    if not re.fullmatch(r"(?:(?:https:)?//[a-zA-Z0-9.-]+/)?[a-zA-Z0-9._/-]*", raw):
        return None
    # urljoin может заменить узел. Проверяем уже разрешённый адрес, включая унаследованный путь.
    url = urljoin(base, raw)
    if len(url) > MAX_PUBLIC_URL or not re.fullmatch(r"https://[a-zA-Z0-9.-]+/[a-zA-Z0-9._/-]*", url):
        return None
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or len(host) > 253 or not HOST.fullmatch(host) or host.endswith(
        (".localhost", ".local", ".internal", ".svc", ".lan", ".home", ".home.arpa",
         ".test", ".invalid", ".example", ".onion", ".arpa")
    ):
        return None
    if PRIVATE.search(host) or OPAQUE.search(host) or "//" in parsed.path:
        return None
    *folders, name = parsed.path.rstrip("/").split("/")
    if any(part.startswith(".") or PRIVATE.search(part) or OPAQUE.search(part) for part in folders):
        return None
    if name.startswith("."):
        return None
    if image:
        if not IMAGE_FILE.search(parsed.path) or DECORATION.search(parsed.path):
            return None
        # UUID и коды Bitrix допустимы только для имени растрового файла.
        if not UUID4.fullmatch(name.rsplit(".", 1)[0]):
            if PRIVATE.search(name) or OPAQUE.search(name) and not BITRIX.fullmatch(parsed.path.rsplit(".", 1)[0]):
                return None
    elif PRIVATE.search(name) or OPAQUE.search(name) and not product_slug(name):
        return None
    return "https://" + host + parsed.path


def label(value):
    """Только короткая подпись товара, без разметки, ссылок и непрозрачных значений."""
    if isinstance(value, str) and len(value) <= 512:
        text = " ".join(value.split())
        if len(text) > 240 or PRIVATE.search(text) or OPAQUE.search(text) or "//" in text:
            return ""
        if re.fullmatch(r"[a-zA-ZÀ-ÖØ-öø-žа-яА-ЯёЁ0-9 ().,_+/№«»–—-]+", text):
            return text
    return ""


class PageImages(HTMLParser):
    """Ссылки из исходного HTML. Данные товара имеют приоритет над оформлением страницы."""

    def __init__(self, base):
        super().__init__()
        self.base = base
        self.has_base = False
        self.in_title = False
        self.page_title = ""
        self.href = self.title = self.anchor = None
        self.json_ld = False
        self.groups = [{}, {}, {}, {}, {}]
        self.picture = None
        self.links_found = {}
        self.metadata_truncated = False

    def add(self, rank, value, alt="", href=None):
        group = self.groups[rank]
        url = public_url(self.base, value, image=True)
        if not url:
            return
        if len(group) > MAX_IMAGES:
            return True
        item = {"url": url}
        if alt:
            item["alt"] = alt
        if href:
            item["href"] = href
        previous = group.setdefault(url, item)
        # Вложенная миниатюра может добавить подпись к уже найденной карточке.
        if href and previous.get("href") == href and alt:
            previous.setdefault("alt", alt)
        elif len(previous) == 1:
            group[url] = item
        return True

    def best_source(self, values):
        """Выбираем одну наибольшую допустимую версию из набора с дескрипторами w или x."""
        best = None
        for key in ("data-srcset", "data-lazy-srcset", "srcset"):
            source = values.get(key, "")
            if len(source) > 65536:
                self.metadata_truncated = True
                continue
            for entry in source.split(","):
                parts = entry.split()
                if not 1 <= len(parts) <= 2:
                    continue
                descriptor = parts[1] if len(parts) == 2 else "1x"
                if not re.fullmatch(r"[0-9]{1,6}(?:w|(?:\.[0-9]{1,3})?x)", descriptor):
                    continue
                size = float(descriptor[:-1])
                if size > 0 and (not best or size > best[0]) and public_url(self.base, parts[0], image=True):
                    best = (size, parts[0])
        return best

    def handle_starttag(self, tag, attrs):
        values = {k: v or "" for k, v in attrs}
        if tag == "title":
            self.in_title = not self.page_title
        elif tag == "base" and "href" in values and not self.has_base:
            self.has_base = True
            href = values["href"]
            if not href:
                # Для пустого первого href сохраняется конечный адрес документа.
                return
            if len(href) < MAX_PUBLIC_URL and re.fullmatch(r"(?:https:)?//[a-zA-Z0-9.-]+", href):
                href += "/"
            # При неподдерживаемой базе остаются только абсолютные HTTPS-адреса.
            self.base = public_url(self.base, href) or ""
        elif tag == "a":
            self.anchor = values.get("href")
            self.href = None if public_url(self.base, self.anchor, image=True) else public_url(self.base, self.anchor)
            for key in (*ORIGINAL_FIELDS, "data-src"):
                if public_url(self.base, values.get(key), image=True):
                    self.anchor = values[key]
                    break
            self.title = label(values.get("title"))
            self.add(0, self.anchor, self.title, self.href)
            if self.href and len(self.links_found) <= MAX_IMAGES:
                self.links_found.setdefault(self.href, None)
        elif tag == "picture":
            self.picture = []
        elif tag == "source" and self.picture is not None:
            candidate = self.best_source(values)
            if candidate and (not self.picture or candidate[0] > self.picture[0][0]):
                self.picture = [candidate]
        elif tag == "script":
            self.json_ld = values.get("type", "").split(";")[0].strip().lower() == "application/ld+json"
        elif tag == "meta":
            key = (values.get("property") or values.get("name") or values.get("itemprop", "")).lower()
            if key in ("og:image", "og:image:url", "og:image:secure_url", "twitter:image", "twitter:image:src", "image"):
                self.add(1, values.get("content"))
        elif tag == "link" and values.get("rel", "").lower() == "image_src":
            self.add(1, values.get("href"))
        elif tag == "img" and values.get("width") not in ("0", "1") and values.get("height") not in ("0", "1"):
            alt = label(values.get("alt"))
            if alt.lower() in ("", "продукт", "товар", "product"):
                alt = label(values.get("title")) or self.title or alt
            # В галерее ссылка вокруг миниатюры часто ведёт на полноразмерный оригинал.
            if self.anchor and self.add(0, self.anchor, alt, self.href):
                return
            for key in ORIGINAL_FIELDS:
                if self.add(0, values.get(key), alt, self.href):
                    return
            for key in ("width", "height"):
                size = values.get(key, "")
                if re.fullmatch(r"[0-9]{1,3}", size) and int(size) <= 48:
                    return
            # Пара «подпись + карточка» полезнее одиночных картинок оформления.
            rank = 2 if alt and self.href else 3 if alt or self.href else 4
            source = self.best_source(values)
            if self.picture and (not source or self.picture[0][0] >= source[0]):
                source = self.picture[0]
            if source and self.add(rank, source[1], alt, self.href):
                return
            for name in ("data-src", "data-lazy-src", "data-lazy", "data-lazyload", "src"):
                if self.add(rank, values.get(name), alt, self.href):
                    break

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "a":
            self.href = self.title = self.anchor = None
        elif tag == "picture":
            self.picture = None
        elif tag == "script":
            self.json_ld = False

    def handle_data(self, data):
        if self.in_title and not self.json_ld:
            # При слишком длинном заголовке отклоняем его целиком.
            self.page_title = (self.page_title + data[:513])[:513]
        elif self.json_ld and len(data) > 65536:
            self.metadata_truncated = True
        elif self.json_ld:
            try:
                self.product(json.loads(data))
            except (ValueError, RecursionError):
                pass

    def product(self, node, depth=0):
        """Обходим описания товаров, статей и галерей без разрешения внешних ссылок JSON-LD."""
        if depth > 8:
            self.metadata_truncated = True
            return
        if isinstance(node, list):
            for item in node:
                self.product(item, depth + 1)
        elif isinstance(node, dict):
            for key in ("@graph", "mainEntity", "hasVariant", "itemListElement", "item"):
                if key in node:
                    self.product(node[key], depth + 1)
            kinds = node.get("@type")
            kinds = kinds if isinstance(kinds, list) else [kinds]
            types = {kind.removeprefix("https://schema.org/") for kind in kinds if isinstance(kind, str)}
            if types.intersection({"Product", "ProductGroup", "Article", "NewsArticle", "BlogPosting", "WebPage",
                                   "ImageGallery", "ImageObject", "Photograph", "Recipe", "CollectionPage"}):
                alt = label(node.get("sku")) or label(node.get("name"))
                href = public_url(self.base, node.get("url"))
                if "ImageObject" in types:
                    self.add(0, node.get("contentUrl") or node.get("url"), alt)
                images = node.get("image")
                for image in images if isinstance(images, list) else [images]:
                    if isinstance(image, dict):
                        image = image.get("contentUrl") or image.get("url")
                    self.add(0, image, alt, href)

    def links(self, title):
        # Совпадение с заголовком повышает приоритет, но не удаляет другие оригиналы.
        matching = [item for item in self.groups[0].values()
                    if len(item.get("alt", "")) >= 24 and title.casefold().startswith(item["alt"].casefold())]
        unique = {item["url"]: item for item in matching}
        for group in self.groups:
            for url, item in group.items():
                # Сохраняем пару «подпись + ссылка» из одного источника.
                if url not in unique or len(unique[url]) == 1:
                    unique[url] = item
        return list(unique.values())


def response_body(page, url, markdown, *, read=False):
    """Сначала резервируем бюджет ссылок, затем заполняем его подписями и текстом."""
    images = PageImages(url)
    images.feed(page)
    images.close()
    title = label(images.page_title)
    pictures = images.links(title)
    fields = {"images": pictures[:MAX_IMAGES]} if pictures else {}
    if images.metadata_truncated:
        fields["metadata_truncated"] = True
    if len(pictures) > MAX_IMAGES:
        fields["images_truncated"] = True
    if pictures and title:
        fields["title"] = title
    if read and images.links_found:
        fields["links"] = list(images.links_found)[:MAX_IMAGES]
        if len(images.links_found) > MAX_IMAGES:
            fields["metadata_truncated"] = True
    if not markdown.strip() and not pictures and not fields.get("links"):
        raise ReadFailure("EMPTY")
    # encoding/json экранирует эти символы даже при выдаче UTF-8.
    escapes = {ord(c): r"\u%04x" % ord(c) for c in "<>&\u2028\u2029"}

    def encode(text):
        fields["markdown"] = text
        return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).translate(escapes).encode()

    limit = MAX_READ_RESPONSE if read else MAX_RESPONSE
    # Даже 50 URL по 320 байт с ключами и разделителями помещаются в ответ чтения.
    if len(encode("")) > limit - 512:
        fields["metadata_truncated"] = True
        fields.pop("links", None)
        if len(encode("")) > limit - 512 and pictures:
            fields["images"] = [{"url": item["url"]} for item in fields["images"]]
        while len(encode("")) > limit - 512 and fields.get("images"):
            # Только для прежнего POST с меньшим лимитом.
            fields["images"].pop()
            fields["images_truncated"] = True
    if len(markdown) <= limit:
        payload = encode(markdown)
        if len(payload) <= limit:
            return payload
    fields["markdown_truncated"] = True
    heading = re.search(r"^# [^\s]", markdown, re.M)
    if heading:
        markdown = markdown[heading.start():]
    low, high = 0, min(len(markdown), limit) + 1
    while low + 1 < high:
        middle = (low + high) // 2
        if len(encode(markdown[:middle])) <= limit:
            low = middle
        else:
            high = middle
    return encode(markdown[:low])


class ReadFailure(Exception):
    """Только фиксированная причина без URL, заголовков, текста и исключений источника."""


def page_url(url):
    """Проверяем каждое полное назначение до передачи имени прокси."""
    if not isinstance(url, str) or len(url) > 2048 or not re.fullmatch(
        r"https://[a-zA-Z0-9.-]+(/[^ #\\\x00-\x1f\x7f]*)?", url
    ):
        raise ReadFailure("POLICY")
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or len(host) > 253 or not HOST.fullmatch(host) or host.endswith(
        (".localhost", ".local", ".internal", ".svc", ".lan", ".home", ".home.arpa", ".onion", ".arpa")
    ):
        raise ReadFailure("POLICY")
    return parsed


def read_html(response):
    """Ограничиваем отдельно размер передачи и распакованного HTML, принимаем один поток gzip."""
    if (len(response.headers.get_all("Content-Type", [])) != 1
            or response.headers.get_content_type() != "text/html" or response.getheader("Content-Range") is not None):
        raise ReadFailure("MIME")
    encoding = response.getheader("Content-Encoding", "identity").lower()
    if encoding not in ("gzip", "identity"):
        raise ReadFailure("ENCODING")
    limit = MAX_COMPRESSED if encoding == "gzip" else MAX_HTML
    length = response.getheader("Content-Length")
    if length is not None:
        if not re.fullmatch(r"[0-9]{1,18}", length) or response.getheader("Transfer-Encoding") is not None:
            raise ReadFailure("TRANSPORT")
        if int(length) > limit:
            raise ReadFailure("LIMIT")
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ReadFailure("LIMIT")
    if length is not None and len(data) != int(length):
        raise ReadFailure("TRANSPORT")
    if not data:
        raise ReadFailure("EMPTY")
    if encoding == "gzip":
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            data = decoder.decompress(data, MAX_HTML + 1)
        except zlib.error:
            raise ReadFailure("ENCODING") from None
        if len(data) > MAX_HTML:
            raise ReadFailure("LIMIT")
        if not decoder.eof or decoder.unused_data:
            raise ReadFailure("ENCODING")
    if not data.strip():
        raise ReadFailure("EMPTY")
    # Суффикс пути не задаёт формат. Отсекаем двоичные ответы с ложным text/html.
    if (b"\x00" in data[:512] or data.startswith((b"\xff\xd8\xff", b"\x89PNG", b"GIF87a", b"GIF89a", b"%PDF-"))
            or data[8:12] == b"WEBP" or data[4:12] in (b"ftypavif", b"ftypavis")):
        raise ReadFailure("MIME")
    return data.decode("utf-8", errors="replace")


def fetch(url, follow=False):
    """Новый CONNECT, проверенный адрес и TLS для каждого шага. Состояние сайта не переносится."""
    seen = set()
    deadline = time.monotonic() + 12
    while True:
        parsed = page_url(url)
        if url in seen or len(seen) > MAX_REDIRECTS:
            raise ReadFailure("REDIRECT")
        seen.add(url)
        host = parsed.hostname
        path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parsed.query:
            path += "?" + quote(parsed.query, safe="/%:@!$&'()*+,;=?-._~")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ReadFailure("TIMEOUT")
        connection = http.client.HTTPSConnection(
            os.environ["PROXY_IPV4"], 3128, timeout=min(remaining, 8), context=ssl.create_default_context()
        )
        try:
            connection.set_tunnel(host, 443)
            connection.request("GET", path, headers={"Host": host, "Accept": "text/html", "Accept-Encoding": "gzip"})
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not follow or not location or len(response.headers.get_all("Location", [])) != 1:
                    raise ReadFailure("REDIRECT")
                if len(location) > 2048 or re.search(r"[\\\x00-\x20\x7f#]", location) or location.startswith("///"):
                    raise ReadFailure("POLICY")
                try:
                    url = urljoin(url, location)
                except ValueError:
                    raise ReadFailure("POLICY") from None
                continue
            if 300 <= response.status < 400:
                raise ReadFailure("REDIRECT")
            if response.status != 200:
                raise ReadFailure("HTTP_STATUS")
            return read_html(response), url
        except TimeoutError:
            raise ReadFailure("TIMEOUT") from None
        except socket.gaierror:
            raise ReadFailure("DNS") from None
        except (OSError, http.client.HTTPException):
            headers = connection.get_proxy_response_headers() or {}
            reason = headers.get("X-Reader-Error")
            raise ReadFailure(reason if reason in ("POLICY", "DNS", "TIMEOUT") else "TRANSPORT") from None
        finally:
            connection.close()


def parameters(environ):
    """GET принимает только разрешённые параметры без повторов. POST принимает только JSON без query."""
    length = int(environ.get("CONTENT_LENGTH") or "0")
    query = environ.get("QUERY_STRING", "")
    if environ["REQUEST_METHOD"] == "GET":
        if length or len(query) > 7168 or not query.isascii() or re.search(r"%(?![0-9A-Fa-f]{2})", query):
            raise ValueError
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=3)
        body = dict(pairs)
        if len(body) != len(pairs) or body.get("follow", "safe") != "safe":
            raise ValueError
        follow = body.pop("follow", None) == "safe"
        return body, follow
    if query or not 0 < length <= 4096 or environ.get("CONTENT_TYPE", "").split(";")[0] != "application/json":
        raise ValueError
    return json.loads(environ["wsgi.input"].read(length)), False


def application(environ, start_response):
    """Не передаём входные заголовки, ошибки источника и отладочный вывод клиенту."""
    status, payload = "404 Not Found", b"{}"
    route = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    if route == ("GET", "/health"):
        status, payload = "200 OK", b'{"status":"ok"}'
    elif route in (("GET", "/md"), ("POST", "/md")):
        read = route[0] == "GET"
        try:
            body, follow = parameters(environ)
            if not isinstance(body, dict) or set(body) != {"url", "f"} or body["f"] != "raw":
                raise ValueError
            page, final_url = fetch(body["url"], follow)
            generator = DefaultMarkdownGenerator(options={"ignore_images": True, "ignore_links": True, "body_width": 0})
            markdown = generator.generate_markdown(page, base_url=final_url).raw_markdown
            if markdown.startswith("Error converting HTML"):
                raise ReadFailure("CONVERSION")
            payload = response_body(page, final_url, markdown, read=read)
            status = "200 OK"
        except ReadFailure as error:
            if read:
                status = "422 Unprocessable Entity"
                payload = json.dumps({"error": "CRAWL_" + str(error)}, separators=(",", ":")).encode()
            else:
                status = "400 Bad Request" if str(error) == "POLICY" else "502 Bad Gateway"
        except ValueError:
            status = "400 Bad Request"
        except Exception:
            status = "502 Bad Gateway"
    start_response(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store"),
                            ("Content-Length", str(len(payload)))])
    return [payload]

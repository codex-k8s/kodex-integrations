"""Ограниченный профиль Crawl4AI. Одна статическая HTML-страница без переходов."""

import http.client
import json
import os
import re
import ssl
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

from crawl4ai.markdown_generation_strategy import DefaultMarkdownGenerator


MAX_RESPONSE = 16 * 1024
MAX_IMAGES = 6
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
OPAQUE = re.compile(r"[a-zA-Z0-9_-]{24,}|[0-9]{10,}")
IMAGE_FILE = re.compile(r"\.(?:jpe?g|png|webp|avif|gif)$", re.I)
DECORATION = re.compile(
    r"(?:^|[._/-])(?:logo|icons?|favicon|sprite|social|share|basket|cart|rub|search|button|btn|spinner|"
    r"placeholder|pixel|facebook|instagram|twitter|telegram|whatsapp|viber|youtube|vk|tg|yt)(?:[._/-]|$)", re.I,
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
    if not isinstance(raw, str) or not 1 <= len(raw) <= 320 or raw.startswith("///"):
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
    if len(url) > 320 or not re.fullmatch(r"https://[a-zA-Z0-9.-]+/[a-zA-Z0-9._/-]*", url):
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

    def add(self, rank, value, alt="", href=None):
        group = self.groups[rank]
        if len(group) >= MAX_IMAGES:
            return
        url = public_url(self.base, value, image=True)
        if not url:
            return
        item = {"url": url}
        if alt:
            item["alt"] = alt
        if href:
            item["href"] = href
        group.setdefault(url, item)
        return True

    def handle_starttag(self, tag, attrs):
        values = {k: v or "" for k, v in attrs}
        if tag == "title":
            self.in_title = not self.page_title
        elif tag == "base" and "href" in values and not self.has_base:
            # При неподдерживаемой базе остаются только абсолютные HTTPS-адреса.
            self.has_base = True
            self.base = public_url(self.base, values["href"]) or ""
        elif tag == "a":
            self.anchor = values.get("href")
            self.href = public_url(self.base, self.anchor)
            self.title = label(values.get("title"))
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
            if self.anchor and self.add(0, self.anchor, alt):
                return
            for key in ("width", "height"):
                size = values.get(key, "")
                if re.fullmatch(r"[0-9]{1,3}", size) and int(size) <= 48:
                    return
            # Пара «подпись + карточка» полезнее одиночных картинок оформления.
            rank = 2 if alt and self.href else 3 if alt or self.href else 4
            for name in ("data-src", "data-original", "src"):
                if self.add(rank, values.get(name), alt, self.href):
                    break

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "a":
            self.href = self.title = self.anchor = None
        elif tag == "script":
            self.json_ld = False

    def handle_data(self, data):
        if self.in_title and not self.json_ld:
            # При слишком длинном заголовке отклоняем его целиком.
            self.page_title = (self.page_title + data[:513])[:513]
        elif self.json_ld and len(data) <= 65536:
            try:
                self.product(json.loads(data))
            except (ValueError, RecursionError):
                pass

    def product(self, node, depth=0):
        """Обходим только узлы описания товара, без разрешения внешних ссылок JSON-LD."""
        if depth > 8:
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
            if any(kind in ("Product", "ProductGroup", "https://schema.org/Product") for kind in kinds):
                alt = label(node.get("sku")) or label(node.get("name"))
                href = public_url(self.base, node.get("url"))
                images = node.get("image")
                for image in images if isinstance(images, list) else [images]:
                    if isinstance(image, dict):
                        image = image.get("contentUrl") or image.get("url")
                    self.add(0, image, alt, href)

    def links(self, title):
        # Если длинная подпись оригинала совпадает с началом заголовка карточки,
        # не примешиваем к нему миниатюры, оформление и соседние рекомендации.
        matching = [item for item in self.groups[0].values()
                    if len(item.get("alt", "")) >= 24 and title.casefold().startswith(item["alt"].casefold())]
        if matching:
            return matching
        unique = {}
        for group in self.groups:
            for url, item in group.items():
                # Сохраняем пару «подпись + ссылка» из одного источника.
                if url not in unique or len(unique[url]) == 1:
                    unique[url] = item
        return list(unique.values())[:MAX_IMAGES]


def response_body(page, url, markdown):
    """Ограничение шлюза действует и после повторного кодирования JSON в Go."""
    images = PageImages(url)
    images.feed(page)
    images.close()
    title = label(images.page_title)
    links = images.links(title)
    fields = {"images": links} if links else {}
    if links and title:
        fields["title"] = title
    # encoding/json экранирует эти символы даже при выдаче UTF-8.
    escapes = {ord(c): r"\u%04x" % ord(c) for c in "<>&\u2028\u2029"}

    def encode(text):
        fields["markdown"] = text
        return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).translate(escapes).encode()

    payload = encode(markdown[:MAX_RESPONSE])
    if len(payload) <= MAX_RESPONSE:
        return payload
    if not links:
        raise OSError
    # Длинное меню до первого заголовка товара не должно вытеснить саму карточку.
    fields["markdown_truncated"] = True
    heading = re.search(r"^# [^\s]", markdown, re.M)
    if heading:
        markdown = markdown[heading.start():]
    low, high = 0, min(len(markdown), MAX_RESPONSE) + 1
    while low + 1 < high:
        middle = (low + high) // 2
        if len(encode(markdown[:middle])) <= MAX_RESPONSE:
            low = middle
        else:
            high = middle
    return encode(markdown[:low])


def fetch(url):
    """Проверяем имя до CONNECT. Проверка адреса и закрепление DNS принадлежат прокси."""
    if not isinstance(url, str) or len(url) > 2048 or not re.fullmatch(
        r"https://[a-zA-Z0-9.-]+(/[^ #\\\x00-\x1f\x7f]*)?", url
    ):
        raise ValueError
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or len(host) > 253 or not HOST.fullmatch(host) or host.endswith((".localhost", ".local", ".internal", ".svc", ".lan")):
        raise ValueError
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="/%:@!$&'()*+,;=?-._~")
    connection = http.client.HTTPSConnection(
        os.environ["PROXY_IPV4"], 3128, timeout=8, context=ssl.create_default_context()
    )
    try:
        connection.set_tunnel(host, 443)
        connection.request("GET", path, headers={"Host": host, "Accept": "text/html"})
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "text/html":
            raise OSError
        if response.getheader("Content-Encoding", "identity") != "identity":
            raise OSError
        page = response.read(1048577)
        if len(page) > 1048576:
            raise OSError
        return page.decode("utf-8", errors="replace")
    finally:
        connection.close()


def parameters(environ):
    """GET принимает только два query-поля. POST принимает только JSON без query."""
    length = int(environ.get("CONTENT_LENGTH") or "0")
    query = environ.get("QUERY_STRING", "")
    if environ["REQUEST_METHOD"] == "GET":
        if length or len(query) > 7168 or not query.isascii() or re.search(r"%(?![0-9A-Fa-f]{2})", query):
            raise ValueError
        return dict(parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=2))
    if query or not 0 < length <= 4096 or environ.get("CONTENT_TYPE", "").split(";")[0] != "application/json":
        raise ValueError
    return json.loads(environ["wsgi.input"].read(length))


def application(environ, start_response):
    """Не передаём входные заголовки, ошибки источника и отладочный вывод клиенту."""
    status, payload = "404 Not Found", b"{}"
    route = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    if route == ("GET", "/health"):
        status, payload = "200 OK", b'{"status":"ok"}'
    elif route in (("GET", "/md"), ("POST", "/md")):
        try:
            body = parameters(environ)
            if not isinstance(body, dict) or set(body) != {"url", "f"} or body["f"] != "raw":
                raise ValueError
            page = fetch(body["url"])
            # Оставляем текст ссылок и таблицы. Внешние изображения и схемы URL не переносим в Markdown.
            generator = DefaultMarkdownGenerator(options={"ignore_images": True, "ignore_links": True, "body_width": 0})
            markdown = generator.generate_markdown(page, base_url=body["url"]).raw_markdown
            if not markdown.strip() or markdown.startswith("Error converting HTML"):
                raise OSError
            payload = response_body(page, body["url"], markdown)
            status = "200 OK"
        except ValueError:
            status, payload = "400 Bad Request", b"{}"
        except Exception:
            status, payload = "502 Bad Gateway", b"{}"
    start_response(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store"),
                            ("Content-Length", str(len(payload)))])
    return [payload]

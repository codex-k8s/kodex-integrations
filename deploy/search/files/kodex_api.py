"""Закрытый JSON-поиск SearXNG с раздельным выбором источников текста и изображений."""

import json
import logging
import re
from itertools import accumulate
from time import monotonic
from unicodedata import normalize
from urllib.parse import unquote, urlsplit

LIMIT = 16 * 1024
BUDGET = 14
WEB = ("bing", "yandex", "duckduckgo")
IMAGES = ("bing images", "yandex images")
KNOWN = (*WEB, *IMAGES, "wikipedia", "braveapi")
# Функциональные слова вопроса не доказывают содержательного совпадения.
STOP = frozenset("""a an and are as at by can do does for from how i in is it of on or the to what
when where which who why with would could you и на по с о а в во от к у для из или при
чем как что когда где зачем кто почему какой какие какая какое это можно ли мне""".split())
WORD = r"[^\W_]+"
COMPOUND = re.compile(WORD + r"(?:[._:/+\-‐‑–—]" + WORD + r")*")
# В запросах с несколькими цифровыми группами пробел не меняет порядок частей.
# Короткую маркировку XR 007 12 A сохраняем целиком, включая суффикс A.
SEPARATOR = r"(?:\s+|[._:/+\-‐‑–—])"
QUERY_PART = re.compile(
    rf"(?:[A-ZА-ЯЁ]{{1,3}}{SEPARATOR})?\d+(?:{SEPARATOR}\d+)+(?:{SEPARATOR}[A-ZА-ЯЁ])?"
    rf"(?!\w|[._:/+\-‐‑–—]\w)|{COMPOUND.pattern}"
)
FILE_SUFFIX = re.compile(r"\.(?:html?|pdf|jpe?g|png|gif|webp|avif|bmp|tiff?|svg)$", re.I)
FAILURES = {"timeout", "access denied", "too many requests", "parsing error", "proxy error",
            "CAPTCHA", "server API error", "unavailable"}


def encode(data):
    # Go повторно кодирует ответ перед выдачей. Учитываем экранирование HTML и разделителей.
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for symbol in "<>&\u2028\u2029":
        text = text.replace(symbol, "\\u%04x" % ord(symbol))
    return text.encode()


def tokens(text):
    return re.findall(WORD, normalize("NFKC", text).casefold().replace("ё", "е"))


def stem(word):
    # Учитываем распространённые окончания, не сокращая короткие слова до одной буквы.
    return re.sub(r"(?<=....)(?:ами|ями|ого|ему|ому|ыми|им|ый|ий|ая|ой|яя|ое|ие|ые|ом|ам|ях|ах|"
                  r"ов|ев|ую|ей|[аеёиоуыюя]|s)$", "", word)


def identifier(parts):
    """Запоминаем позиции концов частей в записи без разделителей, включая последнюю."""
    return "".join(parts), frozenset(accumulate(map(len, parts)))


def criteria(query):
    """Идентификаторы с цифрами требуют все части в исходном порядке и без потери нулей."""
    identifiers, words = [], set()
    query = normalize("NFKC", query)
    for part in QUERY_PART.findall(query):
        parts = tokens(part)
        if any(c.isdigit() for c in part) or len(parts) > 1 and part.isupper():
            if len(parts) > 1:
                # На стыке букв и цифр допустим дополнительный разделитель, например AX700-12 и AX-700/12.
                parts = [run for word in parts for run in re.findall(r"\d+|[^\W\d_]+", word)]
            identifiers.append(identifier(parts))
        else:
            words.update(stem(word) for word in parts if word not in STOP)
    if not words and not identifiers:
        words.update(tokens(query))
    return identifiers, words


def contains_id(needle, parts):
    """Разделитель можно изменить или опустить, но нельзя перенести внутрь другой части."""
    value, ends = needle
    for start, (first, _) in enumerate(parts):
        if not value.startswith(first):
            continue
        offset = 0
        for index in range(start, len(parts)):
            part, boundaries = parts[index]
            if not value.startswith(part, offset):
                break
            if len(ends) > 1 and any(offset + end not in ends for end in boundaries):
                break
            offset += len(part)
            if offset == len(value):
                return True
    return False


def id_parts(text):
    # Не принимаем префикс длинного номера за искомый идентификатор.
    return [identifier(tokens(part)) for part in COMPOUND.findall(normalize("NFKC", text))]


def relevant(row, required):
    identifiers, words = required
    fields = [row[key][:8192] for key in ("title", "content") if isinstance(row.get(key), str)]
    terms = {stem(token) for field in fields for token in tokens(field)}
    if not (words or identifiers) or 3 * len(words & terms) < 2 * len(words):
        return False
    if not identifiers:
        return True
    candidates = [id_parts(field) for field in fields]
    # Не принимаем параметры ссылки (в частности, эхо q) за доказательство совпадения.
    for key in ("url", "img_src"):
        if key in row:
            path = urlsplit(row[key]).path
            if len(path) > 2048:
                continue
            path = unquote(path)
            # Расширение файла не является частью номера. Сохраняем также исходную форму.
            for variant in dict.fromkeys((path, FILE_SUFFIX.sub("", path))):
                candidates.append([part for segment in variant.split("/") for part in id_parts(segment)])
    return all(any(contains_id(needle, field) for field in candidates) for needle in identifiers)


def http_url(value):
    if not isinstance(value, str) or not value.startswith(("https://", "http://")):
        return False
    try:
        split = urlsplit(value)
        return bool(split.hostname and split.username is None and split.password is None)
    except ValueError:
        return False


def item_for(row):
    """Оставляем только полные адреса, без миниатюр и служебных карточек Яндекса."""
    item = {key: row[key] for key in ("engine", "title", "url", "content", "img_src", "source",
                                       "resolution", "publishedDate", "category") if row.get(key)}
    if not http_url(item.get("url")):
        return None
    if item.get("engine") == "yandex" and re.match(
        r"^https?://(?:www\.)?yandex\.ru/(?:genanswer_fake_|ecom_group_encyclopedia(?:[?#]|$))",
        item["url"], re.IGNORECASE
    ):
        return None
    if not http_url(item.get("img_src")):
        item.pop("img_src", None)
    return item


def project(data, engines):
    """Учитываем полную страницу, число пропусков и диагностические поля в бюджете 16 КиБ."""
    results = data["results"]
    total = data.get("page_results", len(results))
    output = {"query": data["query"], "unresponsive_engines": data["unresponsive_engines"],
              "results": [], "available_engines": engines, "page_results": total, "omitted_results": total}
    if "search_status" in data:
        output.update(search_status=data["search_status"], attempts=data["attempts"])
    remaining = LIMIT - len(encode(output))
    for row in results:
        item = item_for(row)
        if item is None:
            continue
        size = len(encode(item)) + bool(output["results"])
        if size <= remaining:
            output["results"].append(item)
            output["omitted_results"] -= 1
            remaining -= size
    if results and not output["results"] and data.get("search_status") in ("MATCH", "PARTIAL"):
        return None
    return encode(output)


class ExplicitEngineRequired(ValueError):
    """Платный источник выбирают только по явному запросу."""


def plan(args, engines, default):
    """Приоритет явного выбора, затем доступные бесплатные источники той же категории."""
    query = args.get("q", "")
    lang = args.get("language", default)
    page = args.get("pageno", "1")
    if (args.get("format") != "json" or not query.strip() or len(query) > 380 or
            not re.fullmatch(r"[1-9]|10", page) or len(args.get("engines", "")) > 100 or
            set(args) - {"q", "engines", "language", "format", "pageno"}):
        raise ValueError
    if "language" in args and lang not in {"ru-RU", "ru", "en", "all"}:
        raise ValueError
    if lang == "auto":
        lang = "ru-RU" if re.search("[а-яё]", query, re.I) else "en" if re.search("[a-z]", query, re.I) else "all"
    selected = list(dict.fromkeys(n.strip() for n in args["engines"].split(","))) if "engines" in args else []
    images = bool(selected and selected[0] in IMAGES)
    if any(n not in KNOWN or (n in IMAGES) != images for n in selected):
        raise ValueError
    category = "images" if images else "general"
    defaults = IMAGES if images else WEB
    if lang.startswith("ru"):
        defaults = tuple(sorted(defaults, key=lambda n: not n.startswith("yandex")))
    elif not images:
        defaults = ("bing", "duckduckgo", "yandex")
    names = selected + [n for n in defaults if n in engines and n not in selected]
    if not names:
        raise ExplicitEngineRequired("explicit engine required")
    return query, lang, int(page), category, names


def search_page(query, lang, page, category, names, engines, fetch):
    """Не выдаём пустую или постороннюю страницу за ответ, если ещё доступен резерв."""
    deadline = monotonic() + BUDGET
    required = criteria(query)
    attempts, failures = [], []
    responded = False
    for index, name in enumerate(names):
        remaining = deadline - monotonic()
        rows, error = [], None
        if name not in engines:
            error = "unavailable"
        elif remaining <= 0:
            error = "timeout"
        else:
            # Ограничиваем каждый запуск и резервируем время другим источникам.
            timeout = min(6, remaining / (len(names) - index))
            try:
                rows, error = fetch(query, lang, page, name, timeout)
            except Exception:
                # Текст исключения внешнего движка может содержать URL и запрос.
                error = "unavailable"
        if error:
            error = error if error in FAILURES else "unavailable"
            failures.append([name, error])
        else:
            responded = True
        matches = []
        for row in rows:
            item = item_for(row)
            if (item and item.get("engine") == name and (category != "images" or "img_src" in item)
                    and relevant(item, required)):
                matches.append(item)
        reason = "MATCH" if matches else "FAILED" if error else "UNRELATED" if rows else "EMPTY"
        attempts.append({"engine": name, "category": category, "outcome": reason})
        data = {"query": query, "results": matches, "page_results": len(rows),
                "unresponsive_engines": failures, "attempts": attempts}
        if matches:
            data["search_status"] = "PARTIAL" if failures else "MATCH"
            body = project(data, engines)
            if body is not None:
                return body
            # Если ни одна полная строка не помещается, пробуем следующую систему.
            attempts[-1]["outcome"] = "TOO_LARGE"
            if not error:
                failures.append([name, "unavailable"])
            data["results"] = []
    data["search_status"] = "NO_MATCH" if not failures else "PARTIAL" if responded else "UNAVAILABLE"
    return project(data, engines)


def fetch_engine(query, lang, page, name, timeout):
    """Передаём буквальный запрос без разбора управляющих префиксов SearXNG."""
    from searx.search import Search
    from searx.search.models import EngineRef, SearchQuery
    from searx.webapp import engines, sxng_request, webutils

    engine = engines[name]
    spec = SearchQuery(query, [EngineRef(name, engine.categories[0])], lang=lang, pageno=page,
                       safesearch=sxng_request.preferences.get_value("safesearch"), timeout_limit=timeout)
    search = Search(spec)
    search.start_time = monotonic()
    search.search_standard()
    result = search.result_container
    error = None
    for failure in result.unresponsive_engines:
        if failure.engine == name:
            error = str(webutils.exception_classname_to_text.get(failure.error_type, "unavailable"))
            break
    if not search.actual_timeout and not error:
        error = "unavailable"
    return json.loads(webutils.get_json_response(spec, result))["results"], error


def create_app():
    """Оставляем штатные проверки и настройки SearXNG до выбора источников."""
    from flask import Response, request
    from searx.webapp import app, engines, settings

    # Исключения движков могут включать исходный URL. Для диагностики используются коды в ответе.
    for namespace in ("searx.engines", "searx.network", "searx.search"):
        logger = logging.getLogger(namespace)
        logger.propagate = False
        logger.handlers = [logging.NullHandler()]

    @app.before_request
    def search():
        if request.path != "/search":
            return None
        names = {name: engine.categories for name, engine in engines.items()
                 if name in KNOWN and not engine.disabled}
        try:
            if any(len(request.args.getlist(key)) != 1 for key in request.args):
                raise ValueError
            profile = plan(request.args, names, settings["search"]["default_lang"])
        except ExplicitEngineRequired:
            return {"error": "no automatic search engine available, specify engines"}, 400
        except ValueError:
            return {"error": "invalid search parameters"}, 400
        body = search_page(*profile, names, fetch_engine)
        if len(body) > LIMIT:
            return {"error": "search metadata too large"}, 502
        report = json.loads(body)
        print(json.dumps({"attempts": report["attempts"], "unresponsive_engines": report["unresponsive_engines"],
                          "search_status": report["search_status"]}), flush=True)
        return Response(body, mimetype="application/json")

    return app

"""Представление поиска для контракта OpenAPI с бюджетом 16 КиБ на JSON."""

import json
import re

LIMIT = 16 * 1024


def encode(data):
    # Go повторно кодирует ответ перед выдачей. Учитываем экранирование HTML и разделителей.
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for symbol in "<>&\u2028\u2029":
        text = text.replace(symbol, "\\u%04x" % ord(symbol))
    return text.encode()


def project(data, engines):
    """Сохраняем полные адреса и тексты выбранных записей, без обрезки URL и встроенных картинок."""
    results = data["results"]
    output = {"query": data["query"], "unresponsive_engines": data["unresponsive_engines"],
              "results": [], "available_engines": engines, "page_results": len(results),
              "omitted_results": len(results)}
    remaining = LIMIT - len(encode(output))
    for row in results:
        item = {key: row[key] for key in ("engine", "title", "url", "content", "img_src", "source",
                                          "resolution", "publishedDate", "category") if row.get(key)}
        if not str(item.get("url", "")).startswith(("https://", "http://")):
            continue
        # Служебная карточка ответа в выдаче Яндекса не ведёт на первоисточник.
        if item.get("engine") == "yandex" and re.match(
            r"^https?://(?:www\.)?yandex\.ru/(?:genanswer_fake_|ecom_group_encyclopedia(?:[?#]|$))",
            item["url"], re.IGNORECASE
        ):
            continue
        if not str(item.get("img_src", "")).startswith(("https://", "http://")):
            item.pop("img_src", None)
        size = len(encode(item)) + bool(output["results"])
        if size <= remaining:
            output["results"].append(item)
            output["omitted_results"] -= 1
            remaining -= size
    return encode(output)


def create_app():
    """Подключаем обработчик только к успешной JSON-выдаче штатного приложения SearXNG."""
    from flask import request
    from searx.webapp import app, engines

    @app.after_request
    def compact(response):
        if request.path != "/search" or response.status_code != 200 or not response.is_json:
            return response
        data = response.get_json()
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            return response
        # Названия для параметра engines берём только из текущего профиля установки.
        names = {name: engine.categories for name, engine in engines.items() if not engine.disabled}
        body = project(data, names)
        if len(body) > LIMIT:
            response.status_code = 502
            body = b'{"error":"search metadata too large"}'
        response.set_data(body)
        return response

    return app

"""Имитаторы ответов через реальный CONNECT внутри Docker без внешней сети."""

import json
import time
from urllib.parse import parse_qs, urlencode, urlsplit

ENGINES = ["bing", "bing images", "yandex", "yandex images"]
QUERY = "XR-007.12/A"
OTHER = "https://article.test/unrelated"
IMAGE = "https://article.test/image.jpg"


def response(host, target, link):
    params = parse_qs(urlsplit(target).query)
    if host == "www.bing.com":
        assert params["q"] == [QUERY] and params["setlang"] == ["ru"]
        if target.startswith("/images/async?"):
            # Ровно один медленный запрос. Реальный предел ожидания движка равен шести секундам.
            time.sleep(8)
            return None
        assert target.startswith("/search?")
        return (f'<html><ol id="b_results"><li class="b_algo"><h2><a href="{OTHER}">'
                'XR-0071.2/A</a></h2><p>Unrelated document</p></li></ol></html>').encode()
    assert host == "yandex.ru" and params["text"] == [QUERY]
    if target.startswith("/images/search?"):
        viewer = {"snippet": {"url": link, "title": QUERY, "text": "Product image"},
                  "dups": [{"url": IMAGE, "w": 1200, "h": 800}]}
        entities = {"one": {"viewerData": viewer, "image": IMAGE}}
        state = json.dumps({"location": "/images/search/", "initialState": {"serpList": {"items": {"entities": entities}}}})
        return f"<html><div data-state='{state}'></div></html>".encode()
    assert target.startswith("/search/site/?") and params["lang"] == ["ru"]
    return (f'<html><li class="serp-item"><h3 class="b-serp-item__title"><a class="b-serp-item__title-link" '
            f'href="{link}"><span>{QUERY}</span></a></h3></li></html>').encode()


def check(call, seen, link):
    for images in (False, True):
        suffix = " images" if images else ""
        args = {"q": QUERY, "engines": "bing" + suffix, "language": "ru-RU", "format": "json"}
        started = time.monotonic()
        code, result = call("/search", query=urlencode(args))
        assert code == 200 and time.monotonic() - started < 14
        assert result["search_status"] == ("PARTIAL" if images else "MATCH")
        assert result["unresponsive_engines"] == ([["bing images", "timeout"]] if images else [])
        assert [x["outcome"] for x in result["attempts"]] == ["FAILED" if images else "UNRELATED", "MATCH"]
        assert [x["engine"] for x in result["attempts"]] == ["bing" + suffix, "yandex" + suffix]
        assert [x["url"] for x in result["results"]] == [link]
        assert OTHER not in json.dumps(result) and QUERY not in json.dumps(result["attempts"])
        if images:
            assert result["results"][0]["img_src"] == IMAGE
    assert len(seen) == 4

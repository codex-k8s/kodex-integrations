"""Движок SearXNG с раздельной диагностикой ответов Bing Web."""

from urllib.parse import parse_qsl, urlencode, urlsplit

from searx.engines import bing
from searx.exceptions import (
    SearxEngineAccessDeniedException,
    SearxEngineCaptchaException,
    SearxEngineXPathException,
)
from searx.network import raise_for_httperror

about = bing.about
categories = bing.categories
safesearch = bing.safesearch
market = ""


def setup(_settings):
    # SearXNG присваивает traits по имени bing до вызова setup.
    bing.traits = traits
    return not market or market in traits.regions


def request(query, params):
    bing.request(query, params)
    if market:
        url = urlsplit(params["url"])
        values = [(k, v) for k, v in parse_qsl(url.query, keep_blank_values=True) if k not in ("cc", "mkt")]
        values.append(("mkt", traits.regions[market]))
        params["url"] = url._replace(query=urlencode(values)).geturl()
    params["allow_redirects"] = False
    # Проверим и HTML-запрос проверки пользователя с кодом 403, затем обычные ошибки SearXNG.
    params["raise_for_httperror"] = False


def response(resp):
    if resp.status_code in (200, 403, 429, 503) and "text/html" in resp.headers.get("content-type", "").lower() and resp.content:
        if resp.html().xpath(
            '//*[@id="b_captcha" or @id="b_captchaContainer" or @id="captcha" or @id="b_challenge"'
            ' or contains(concat(" ",normalize-space(@class)," ")," g-recaptcha ")'
            ' or contains(concat(" ",normalize-space(@class)," ")," cf-turnstile ")]'
            ' | //form[contains(@action,"/captcha") or contains(@action,"/challenge")]'
            ' | //iframe[contains(@src,"/recaptcha/") or contains(@src,"challenges.cloudflare.com/")]'
        ):
            raise SearxEngineCaptchaException()
    raise_for_httperror(resp)
    if resp.status_code != 200:
        raise SearxEngineAccessDeniedException(message="Unexpected Bing response")
    if "text/html" not in resp.headers.get("content-type", "").lower() or not resp.content:
        raise SearxEngineXPathException("b_results", "Missing Bing HTML")
    results = bing.response(resp)
    if results:
        return results
    # Отсутствие известной разметки результата само по себе не доказывает пустую выдачу.
    if resp.html().xpath('//ol[@id="b_results"]/li[contains(concat(" ",normalize-space(@class)," ")," b_no ")]'):
        return []
    raise SearxEngineXPathException("b_results", "Unrecognized Bing results")

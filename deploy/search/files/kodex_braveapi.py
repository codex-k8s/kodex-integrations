"""Запрещаем перенос подписочного ключа Brave API при перенаправлении."""

from searx.engines import braveapi
from searx.exceptions import SearxEngineAPIException

about = braveapi.about
categories = braveapi.categories
paging = braveapi.paging
safesearch = braveapi.safesearch
time_range_support = braveapi.time_range_support
max_page = braveapi.max_page


def setup(settings):
    braveapi.api_key = settings["api_key"]
    braveapi.results_per_page = settings["results_per_page"]
    return braveapi.setup(settings)


def request(query, params):
    braveapi.request(query, params)
    params["allow_redirects"] = False


def response(resp):
    if resp.status_code != 200:
        raise SearxEngineAPIException("Unexpected Brave API response")
    return braveapi.response(resp)

"""Проверки GET /md без внешней сети. Реальные TLS, прокси и Crawl4AI проверяет smoke.py."""

import gzip
import http.client
import json
import os
import socket
import sys
import unittest
from email.message import Message
from io import BytesIO
from unittest.mock import Mock, patch
from urllib.parse import urlencode

from test import CHART


class ReaderTests(unittest.TestCase):
    def setUp(self):
        module = Mock()
        self.generator = module.DefaultMarkdownGenerator.return_value
        self.generator.generate_markdown.return_value.raw_markdown = "Текст"
        self.reader = {}
        with patch.dict(sys.modules, {"crawl4ai.markdown_generation_strategy": module}):
            source = (CHART / "files/reader.py").read_text()
            exec(compile(source, "reader.py", "exec"), self.reader)
        self.https = self.enterContext(patch.object(http.client, "HTTPSConnection"))
        self.enterContext(patch.dict(os.environ, {"PROXY_IPV4": "192.0.2.10"}))

    def reply(self, body=b"<article>Test</article>", *, status=200, mime="text/html", **headers):
        if isinstance(body, str):
            body = body.encode()
        response = Mock(status=status, headers=Message())
        response.headers["Content-Type"] = mime
        for key, value in headers.items():
            response.headers[key.replace("_", "-")] = value
        response.getheader = response.headers.get
        response.read = BytesIO(body).read
        return response

    def request(self, *replies, url="https://shop.example.org/index", follow=True):
        self.https.reset_mock()
        self.https.return_value.getresponse.side_effect = replies
        params = {"url": url, "f": "raw"}
        if follow:
            params["follow"] = "safe"
        status = Mock()
        result, = self.reader["application"](
            {"REQUEST_METHOD": "GET", "PATH_INFO": "/md", "QUERY_STRING": urlencode(params)}, status
        )
        self.assertLessEqual(len(result), 20 * 1024)
        return status.call_args.args[0][:3], json.loads(result)

    def rejected(self, reason, *args, **kwargs):
        self.assertEqual(self.request(*args, **kwargs), ("422", {"error": "CRAWL_" + reason}))

    def test_limit_with_and_without_compression(self):
        limit = 10 * 1024 * 1024
        end = b'<img src="/end.png">'
        for size in (limit - 1, limit, limit + 1):
            page = b"x" * (size - len(end)) + end
            for encoding in ("identity", "gzip"):
                with self.subTest(encoding=encoding, size=size):
                    response = self.reply(gzip.compress(page) if encoding == "gzip" else page,
                                          Content_Encoding=encoding)
                    if size > limit:
                        self.rejected("LIMIT", response)
                    else:
                        self.assertEqual(self.request(response), ("200", {"markdown": "Текст", "images": [
                            {"url": "https://shop.example.org/end.png"}]}))
        for bad in (b"bad", gzip.compress(b"test")[:-1], gzip.compress(b"test") * 2):
            self.rejected("ENCODING", self.reply(bad, Content_Encoding="gzip"))
        self.rejected("ENCODING", self.reply(Content_Encoding="br"))
        self.rejected("TRANSPORT", self.reply(Content_Length="999"))

    def test_destinations_and_redirect_budget(self):
        self.rejected("REDIRECT", self.reply(status=302, Location="/page"), follow=False)
        self.assertEqual(self.https.call_count, 1)
        self.rejected("REDIRECT", self.reply(status=302, Location="/index"))
        self.rejected("REDIRECT", *(self.reply(status=307, Location=f"/next/{i}") for i in range(4)))
        self.assertEqual(self.https.call_count, 4)
        for location in ("//127.0.0.1/a", "https://169.254.169.254/", "https://user@site.org/",
                         "https://service.svc/a", "https://[::1]/", "http://example.org/", "///host/a"):
            with self.subTest(location=location):
                self.rejected("POLICY", self.reply(status=301, Location="/initial"),
                              self.reply(status=308, Location=location))
                self.assertEqual(self.https.call_count, 2)

    def test_actual_mime_and_safe_failures(self):
        self.assertEqual(self.request(self.reply(), url="https://example.org/page.jpg")[0], "200")
        self.rejected("MIME", self.reply(mime="image/jpeg"))
        self.rejected("MIME", self.reply(b"\xff\xd8\xffimage"))
        self.rejected("MIME", self.reply(b"RIFF1234WEBP"))
        duplicate = self.reply()
        duplicate.headers["Content-Type"] = "image/png"
        self.rejected("MIME", duplicate)
        self.rejected("MIME", self.reply(Content_Range="bytes 1-10/50"))
        self.rejected("EMPTY", self.reply(b""))
        self.rejected("EMPTY", self.reply(b" \t\n"))
        self.rejected("TIMEOUT", TimeoutError("PRIVATE"))
        self.rejected("DNS", socket.gaierror("PRIVATE"))
        self.rejected("TRANSPORT", ConnectionRefusedError("PRIVATE"))
        for code in (403, 404, 429, 503):
            self.rejected("HTTP_STATUS", self.reply(b"PRIVATE", status=code))

    def test_article_catalog_gallery(self):
        page = """
        <meta property="og:image" content="../cover.webp">
        <script type="application/ld+json">
          {"@graph":[{"@type":"NewsArticle","image":{"contentUrl":"article.jpg"}},
                     {"@type":"ImageObject","contentUrl":"graphic.avif"}]}
        </script>
        <a href="/news">Следующая статья</a>
        <img src="low.png" srcset="low.png 200w, large.png 1000w, placeholder.png 1200w">
        <picture><source srcset="preview.png 1x, full.png 2x"><img src="thumb.png"></picture>
        <img data-lazy-src="lazy.jpg" src="placeholder.jpg">
        <a href="original.jpg"><img src="preview.jpg"></a>
        <a data-src="gallery.jpg"><img src="small-gallery.jpg"></a>
        <a href="standalone.jpg">Оригинал</a>
        <a href="../item"><img data-zoom-image="detail.jpg" src="small.jpg" alt="Артикул"></a>
        <a href="/private?a=PRIVATE">Скрытая ссылка</a>
        """
        code, result = self.request(self.reply(status=302, Location="https://cdn.example.org/archive/page"),
                                    self.reply(page))
        self.assertEqual(code, "200")
        self.assertEqual([call.args for call in self.https.return_value.set_tunnel.call_args_list],
                         [("shop.example.org", 443), ("cdn.example.org", 443)])
        self.assertEqual(result["links"], ["https://cdn.example.org/news", "https://cdn.example.org/item"])
        self.assertEqual({img["url"] for img in result["images"]}, {"https://cdn.example.org/" + item for item in (
            "cover.webp", "archive/article.jpg", "archive/graphic.avif", "archive/large.png", "archive/full.png",
            "archive/lazy.jpg", "archive/original.jpg", "archive/gallery.jpg", "archive/standalone.jpg", "archive/detail.jpg")})
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_gallery_preserves_product_links(self):
        for key in ("data-src", "data-full"):
            with self.subTest(key=key):
                page = "".join(f'<a href="/item/{i}" {key}="slide{i}.jpg"><img alt="Код {i}" src="thumb.jpg"></a>'
                               for i in range(49))
                page += '<a href="/product?a=private" data-src="last.jpg"></a>'
                code, result = self.request(self.reply(page))
                self.assertEqual(code, "200")
                self.assertEqual(len(result["images"]), 50)
                self.assertEqual(result["links"], [f"https://shop.example.org/item/{i}" for i in range(49)])
                self.assertNotIn("private", json.dumps(result))
                for i, image in enumerate(result["images"][:49]):
                    self.assertTrue(image["url"].endswith(f"/slide{i}.jpg"))
                    self.assertEqual(image["href"], result["links"][i])
                    self.assertEqual(image["alt"], f"Код {i}")

    def test_base_origin_and_empty_base(self):
        source = "https://shop.example.org/section/index"
        origin = "https://cdn.example.org"
        page = '<a href="next"></a>' + "".join(f'<img src="photo{i}.jpg">' for i in range(51))
        for href in (origin + "/", origin, "//cdn.example.org", ""):
            with self.subTest(href=href):
                base = origin if href else "https://shop.example.org/section"
                html = f'<base href="{href}"><base href="https://other.example.org/">' + page
                code, result = self.request(self.reply(html), url=source)
                self.assertEqual(code, "200")
                self.assertEqual(result["links"], [base + "/next"])
                self.assertEqual(result["images"], [{"url": f"{base}/photo{i}.jpg"} for i in range(50)])
                self.assertTrue(result["images_truncated"])
        for href in ("http://cdn.example.org", "https://127.0.0.1", "//[::1]", "//intranet.svc", "///cdn.example.org",
                     "https://user@cdn.example.org", "//cdn.example.org:8443", origin + "?v=1", origin + "#part"):
            with self.subTest(rejected=href):
                html = f'<base href="{href}">' + page + f'<img src="{origin}/absolute.jpg">'
                code, result = self.request(self.reply(html), url=source)
                self.assertEqual(code, "200")
                self.assertEqual(result, {"markdown": "Текст", "images": [{"url": origin + "/absolute.jpg"}]})

    def test_links_without_text_or_images(self):
        self.generator.generate_markdown.return_value.raw_markdown = ""
        invalid = '<a href="/news?token=excluded"></a><a href="http://example.org/"></a>'
        self.rejected("EMPTY", self.reply(invalid))
        page = invalid + '<a href="/news"><img width="24" src="/icon.jpg"></a>' * 60
        self.assertEqual(self.request(self.reply(page)), ("200", {
            "markdown": "", "links": ["https://shop.example.org/news"]}))
        links = [f"https://shop.example.org/article/{i}" for i in range(51)]
        code, result = self.request(self.reply("".join(f'<a href="{link}"></a>' for link in links)))
        self.assertEqual((code, result), ("200", {"markdown": "", "links": links[:50], "metadata_truncated": True}))

    def test_filter_before_quota_and_keep_large_urls(self):
        self.generator.generate_markdown.return_value.raw_markdown = "<&>" * 10000
        for count in (49, 50, 51):
            urls = [f"https://cdn.example.org/{'a/' * 145}{i:02}.jpg" for i in range(count)]
            self.assertEqual(len(urls[0]), 320)
            page = ('<img src="/icon.jpg"><img src="/no-image.jpg"><img src="/blank.gif">'
                    f'<img src="{urls[0]}">') * 75
            page += "".join(f'<img src="{url}" alt="{"а" * 216}">' for url in urls)
            code, result = self.request(self.reply(page))
            self.assertEqual(code, "200")
            self.assertEqual([image["url"] for image in result["images"]], urls[:50])
            self.assertEqual(result.get("images_truncated", False), count == 51)
            self.assertTrue(result["metadata_truncated"] and result["markdown_truncated"])
            self.assertTrue(result["markdown"])


if __name__ == "__main__":
    unittest.main()

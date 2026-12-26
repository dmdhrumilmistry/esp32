"""The guide (web/docs/) must match the pages it describes, and must stay free of scripts: it shares its origin with
the browser client, which keeps keys in localStorage."""
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "web/docs/index.html"


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.ids, self.links, self.labels, self.tags, self.attrs = [], [], [], set(), set()
        self.label = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.add(tag)
        self.attrs.update(a)
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "a":
            self.links.append(a["href"])
        if a.get("class") == "ui":
            self.label = ""

    def handle_data(self, data):
        if self.label is not None:
            self.label += data

    def handle_endtag(self, tag):
        if tag == "b" and self.label is not None:
            self.labels.append(self.label)
            self.label = None


class TestGuide(unittest.TestCase):
    def setUp(self):
        self.page = Page(GUIDE.read_text(encoding="utf-8"))

    def test_links(self):
        self.assertEqual(len(self.page.ids), len(set(self.page.ids)))
        for link in self.page.links:
            if link.startswith("#"):
                self.assertIn(link[1:], self.page.ids)
            elif not link.startswith("https://"):
                self.assertTrue((GUIDE.parent / link).resolve().exists(), link)
        for path in re.findall(r"esp32/blob/main/([^\"]+)", GUIDE.read_text(encoding="utf-8")):
            self.assertTrue((ROOT / path).exists(), path)

    def test_quoted_labels_exist(self):
        ui = "".join((ROOT / p).read_text(encoding="utf-8") for p in ("firmware/main/www/index.html", "web/index.html"))
        ui = ui.replace("&amp;", "&")
        self.assertGreater(len(self.page.labels), 20)
        for label in self.page.labels:
            self.assertIn(label, ui)

    def test_no_scripts(self):
        self.assertFalse(self.page.tags & {"script", "iframe", "form", "object", "embed"})
        self.assertFalse([a for a in self.page.attrs if a.startswith("on")])
        self.assertIn("default-src 'none'", GUIDE.read_text(encoding="utf-8"))
        self.assertNotIn("script-src", GUIDE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

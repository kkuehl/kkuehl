"""Tests for render_afl.py. Run with `python -m unittest discover scripts`."""

import unittest
import xml.dom.minidom
from datetime import datetime, timezone

import render_afl
from render_afl import DARK, LIGHT, Pull, ago, findings, fit_lines, languages, render, span

NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


def pull(repo, number, title, state, created, merged=None, language="C"):
    def day(text):
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)

    return Pull(repo, number, title, state, day(created), day(merged) if merged else None, language)


PULLS = [
    pull("frida/frida-gum", 1, "interceptor: Fix hang at process exit", "MERGED", "2026-12-18", "2026-12-21"),
    pull("frida/frida-gum", 2, "Fix a deadlock in the stalker", "MERGED", "2026-11-01", "2026-11-02"),
    pull("frida/frida-core", 3, "meson: apply the symbol prefix", "OPEN", "2026-12-28", language="Vala"),
    pull("AFLplusplus/LibAFL", 4, "libafl_frida: fix a data race", "CLOSED", "2026-10-01", language="Rust"),
    pull("google/syzkaller", 5, "Add a <new> & improved parser", "MERGED", "2014-07-16", "2014-07-20", "Go"),
]


class Helpers(unittest.TestCase):
    def test_fit_lines_counts_what_is_left_out(self):
        cases = [
            (["aa", "bb", "cc"], 8, 1, ["aa bb cc"]),
            (["aa", "bb", "cc"], 7, 1, ["aa +2"]),
            (["aa", "bb", "cc", "dd"], 5, 2, ["aa bb", "cc dd"]),
            (["aa", "bb", "cc", "dd", "ee"], 5, 2, ["aa bb", "cc +2"]),
            ([], 5, 2, ["", ""]),
        ]
        for words, limit, lines, expected in cases:
            self.assertEqual(fit_lines(words, limit, lines), expected, words)

    def test_span_and_ago(self):
        then = datetime(2014, 7, 16, tzinfo=timezone.utc)
        self.assertEqual(span(then, NOW), "12 years, 5 months")
        self.assertEqual(ago(NOW, NOW), "today")
        self.assertEqual(ago(datetime(2026, 12, 29, 23, tzinfo=timezone.utc), NOW), "1 day ago")
        self.assertEqual(ago(datetime(2026, 12, 21, tzinfo=timezone.utc), NOW), "9 days ago")
        self.assertEqual(ago(then, NOW), "12 years, 5 months ago")

    def test_findings_are_counted_from_titles(self):
        self.assertEqual(dict(findings(PULLS)), {"hangs": 1, "deadlocks": 1, "races": 1})

    def test_languages_are_ordered_by_pull_requests(self):
        self.assertEqual(languages(PULLS)[0], "c")
        self.assertCountEqual(languages(PULLS), ["c", "vala", "rust", "go"])


class Render(unittest.TestCase):
    def test_the_screen_reports_the_record(self):
        svg = render(PULLS, NOW, DARK)
        xml.dom.minidom.parseString(svg)
        for expected in (
            "5 pull requests, 3 merged, across 4 projects",
            ">5 PRs<",
            ">3 merged<",
            ">1 open<",
            ">75.0%<",  # 3 merged of the 4 that were decided
            ">4 repos<",
            ">12 years, 5 months<",
            ">9 days ago<",
            ">frida/frida-core #3<",
            "Add a &lt;new&gt; &amp; improved parser",
            ">refreshed 2026-12-30<",
        ):
            self.assertIn(expected, svg)

    def test_an_empty_record_still_draws(self):
        svg = render([], NOW, LIGHT)
        xml.dom.minidom.parseString(svg)
        self.assertIn(">nothing open<", svg)
        self.assertIn(LIGHT["bg"], svg)

    def test_both_themes_share_a_layout(self):
        dark, light = render(PULLS, NOW, DARK), render(PULLS, NOW, LIGHT)
        for color in set(DARK.values()) | set(LIGHT.values()):
            dark, light = dark.replace(color, ""), light.replace(color, "")
        self.assertEqual(dark, light)

    def test_rotating_fields_get_their_keyframes(self):
        many = PULLS + [pull("frida/idun", 9 + n, f"change {n}", "OPEN", "2026-12-01") for n in range(5)]
        svg = render(many, NOW, DARK)
        self.assertIn(f"@keyframes cyc{render_afl.ROTATE_LINES}", svg)
        self.assertNotIn("@keyframes cyc1 ", svg)


if __name__ == "__main__":
    unittest.main()

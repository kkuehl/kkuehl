#!/usr/bin/env python3
"""Render afl.svg and afl-light.svg: the profile as an AFL++ status screen, from the public
pull-request record.

Reads GITHUB_TOKEN, which the GraphQL API requires. Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

USER = "kkuehl"
ROOT = Path(__file__).resolve().parent.parent

# Corpus rows: a label and the owners (or owner/repo) whose pull requests it counts.
GROUPS = [
    ("frida", ["frida", "frida-forks"]),
    ("radare", ["radareorg", "nowsecure/r2frida"]),
    ("mozilla", ["MozillaSecurity"]),
    ("LibAFL", ["AFLplusplus"]),
]
# Short names for repositories in the corpus rows.
SHORT = {"frida-core": "core", "frida-gum": "gum", "frida-rust": "rust", "radare2-mcp": "mcp", "LibAFL": "libafl_frida"}

# Repositories named first in the "also" row, when there is a pull request to them.
ALSO_FIRST = ["fuzzilli", "syzkaller", "suricata", "zword", "libimobiledevice", "windows-drivers-rs"]

# Curated: neither can be read reliably from the pull-request record.
OS = ["windows linux darwin", "android ios"]
ARCH = ["x86 x64 arm64 armbe8"]

# Short names for the languages GitHub reports; anything else is lowercased.
LANGUAGES = {"JavaScript": "js", "TypeScript": "ts", "Objective-C": "objc", "Jupyter Notebook": "jupyter"}

# The "findings in depth" rows: a label and the pattern a pull request title must match.
FINDINGS = [
    ("hangs", r"\bh(?:a|u)ng(?:s|ing)?\b"),
    ("deadlocks", r"\bdead-?lock"),
    ("races", r"\brac(?:e|es|y|ing)\b"),
    ("crashes", r"\bcrash|\bsegfault|\bpanic"),
    ("leaks", r"\bleak"),
    ("overflows", r"\boverflow|\bout[- ]of[- ]bounds|\boob\b"),
    ("use after free", r"\buse[- ]after[- ]free|\buaf\b|\bdouble[- ]free"),
]

TAGLINE = "builder of security products, offense and defense"
LOCATION = "chicago, il"

# How many characters fit in each column, at the widest monospace font a reader may have.
FIND_CHARS = 41
REPOS_CHARS = 29
ALSO_CHARS = 29
LANG_CHARS = 24

# Seconds each line of a rotating field stays up, and how many lines one field rotates through.
ROTATE_SECONDS = 4
ROTATE_LINES = 4

WIDTH, HEIGHT = 846, 546

DARK = {
    "bg": "#0d1117", "edge": "#30363d", "text": "#c9d1d9", "k": "#8b949e", "w": "#f0f6fc", "y": "#e3b341",
    "c": "#56d4dd", "g": "#3fb950", "r": "#ff7b72", "p": "#d2a8ff", "box": "#6e7681", "barbg": "#21262d",
}  # fmt: skip
LIGHT = {
    "bg": "#ffffff", "edge": "#d0d7de", "text": "#24292f", "k": "#57606a", "w": "#1f2328", "y": "#9a6700",
    "c": "#1b7c83", "g": "#1a7f37", "r": "#cf222e", "p": "#8250df", "box": "#8c959f", "barbg": "#eaeef2",
}  # fmt: skip
OUTPUTS = {"afl.svg": DARK, "afl-light.svg": LIGHT}

QUERY = """
query($login: String!, $after: String) {
  user(login: $login) {
    pullRequests(first: 100, after: $after, orderBy: {field: CREATED_AT, direction: DESC}) {
      totalCount
      pageInfo { hasNextPage endCursor }
      nodes {
        title number state createdAt mergedAt
        repository { nameWithOwner isPrivate owner { login } primaryLanguage { name } }
      }
    }
  }
}
"""


@dataclass(frozen=True)
class Pull:
    repo: str
    number: int
    title: str
    state: str  # OPEN, MERGED or CLOSED
    created: datetime
    merged: datetime | None
    language: str | None


def graphql(query: str, **variables: str | None) -> dict:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN is not set: the GraphQL API has no anonymous access")
    request = urllib.request.Request(
        "https://api.github.com/graphql",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Authorization": f"Bearer {token}", "User-Agent": USER},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    if payload.get("errors"):
        raise RuntimeError(f"GraphQL query failed: {payload['errors']}")
    return payload["data"]


def timestamp(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def pull_requests() -> list[Pull]:
    """Every public pull request the user opened outside their own repositories."""
    found: list[Pull] = []
    seen = 0
    after = None
    while True:
        connection = graphql(QUERY, login=USER, after=after)["user"]["pullRequests"]
        for node in connection["nodes"]:
            seen += 1
            if node is None:
                continue
            repository = node["repository"]
            if repository["isPrivate"] or repository["owner"]["login"] == USER:
                continue
            found.append(
                Pull(
                    repo=repository["nameWithOwner"],
                    number=node["number"],
                    title=node["title"],
                    state=node["state"],
                    created=timestamp(node["createdAt"]),
                    merged=timestamp(node["mergedAt"]) if node["mergedAt"] else None,
                    language=(repository["primaryLanguage"] or {}).get("name"),
                )
            )
        if not connection["pageInfo"]["hasNextPage"]:
            break
        after = connection["pageInfo"]["endCursor"]
    if seen != connection["totalCount"]:
        raise RuntimeError(f"read {seen} of {connection['totalCount']} pull requests; not drawing a partial screen")
    return found


def fit(words: list[str], limit: int) -> tuple[str, int]:
    """As many of `words` as fit in `limit` characters, in order, and how many it took."""
    line = ""
    taken = 0
    for word in words:
        candidate = f"{line} {word}".strip()
        if len(candidate) > limit:
            break
        line = candidate
        taken += 1
    return line, taken


def fit_lines(words: list[str], limit: int, lines: int) -> list[str]:
    """`words` over at most `lines` lines; the last one ends in "+N" when N words are left out."""
    out: list[str] = []
    rest = words
    for index in range(lines):
        last = index == lines - 1
        line, taken = fit(rest, limit)
        if last and taken < len(rest):
            # Leave room for the count of what is left out.
            while taken and len(f"{line} +{len(rest) - taken}") > limit:
                taken -= 1
                line = " ".join(rest[:taken])
            line = f"{line} +{len(rest) - taken}".strip()
        out.append(line)
        rest = rest[taken:]
    return out


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def span(since: datetime, now: datetime) -> str:
    months = (now.year - since.year) * 12 + now.month - since.month - (now.day < since.day)
    years, months = divmod(months, 12)
    return f"{years} years, {months} months"


def ago(then: datetime, now: datetime) -> str:
    """How long ago, to the day: the screen is redrawn once a day."""
    days = (now.date() - then.date()).days
    if days <= 0:
        return "today"
    if days == 1:
        return "1 day ago"
    if days < 60:
        return f"{days} days ago"
    return f"{span(then, now)} ago"


def findings(pulls: list[Pull]) -> list[tuple[str, int]]:
    """The bug classes named in pull request titles, most frequent first."""
    counts = [(label, sum(1 for p in pulls if re.search(pattern, p.title, re.IGNORECASE))) for label, pattern in FINDINGS]
    return sorted((c for c in counts if c[1]), key=lambda c: c[1], reverse=True)


def languages(pulls: list[Pull]) -> list[str]:
    """The primary languages of the repositories, by pull requests to them."""
    counts = Counter(p.language for p in pulls if p.language)
    return [LANGUAGES.get(name, name.lower()) for name, _ in counts.most_common()]


def render(pulls: list[Pull], now: datetime, colors: dict[str, str]) -> str:
    merged = sorted((p for p in pulls if p.merged), key=lambda p: p.merged, reverse=True)
    opened = sorted((p for p in pulls if p.state == "OPEN"), key=lambda p: p.created, reverse=True)
    rejected = sum(1 for p in pulls if p.state == "CLOSED")
    by_repo = Counter(p.repo for p in pulls)

    rows = []
    grouped: set[str] = set()
    for label, owners in GROUPS:
        repos = Counter({r: n for r, n in by_repo.items() if r in owners or r.split("/")[0] in owners})
        if not repos:
            continue
        grouped.update(repos)
        names = [SHORT.get(r.split("/")[1], r.split("/")[1]) for r, _ in repos.most_common()]
        rows.append((label, fit_lines(names, REPOS_CHARS, 1)[0], sum(repos.values())))
    rows.sort(key=lambda row: row[2], reverse=True)
    rest = [r.split("/")[1] for r, _ in by_repo.most_common() if r not in grouped]
    rest.sort(key=lambda name: ALSO_FIRST.index(name) if name in ALSO_FIRST else len(ALSO_FIRST))
    also = fit_lines(rest, ALSO_CHARS, 2)

    top = max((count for _, _, count in rows), default=1)
    decided = len(merged) + rejected
    stability = f"{100 * len(merged) / decided:.1f}%" if decided else "n/a"

    out: list[str] = []
    add = out.append
    rotations: set[int] = set()

    def pair(x: int, y: int, key: str, value: str, cls: str = "w") -> None:
        add(f'<text x="{x}" y="{y}" text-anchor="end" class="k">{escape(key)} :</text>')
        add(f'<text x="{x + 10}" y="{y}" class="{cls}">{escape(value)}</text>')

    def rotate(x: int, y: int, key: str, values: list[str], cls: str = "w") -> None:
        """A field whose value cycles through `values`, in step with every field of the same length."""
        add(f'<text x="{x}" y="{y}" text-anchor="end" class="k">{escape(key)} :</text>')
        if len(values) == 1:
            add(f'<text x="{x + 10}" y="{y}" class="{cls}">{escape(values[0])}</text>')
            return
        rotations.add(len(values))
        for index, value in enumerate(values):
            first = " first" if index == 0 else ""
            add(
                f'<text x="{x + 10}" y="{y}" class="{cls} cyc cyc{len(values)}{first}" '
                f'style="animation-delay:{ROTATE_SECONDS * index}s">{escape(value)}</text>'
            )

    def panel(x: int, y: int, width: int, height: int, label: str) -> None:
        add(f'<rect class="box" x="{x}" y="{y}" width="{width}" height="{height}"/>')
        add(f'<rect x="{x + 12}" y="{y - 8}" width="{len(label) * 8 + 14}" height="16" fill="{colors["bg"]}"/>')
        add(f'<text class="lbl" x="{x + 18}" y="{y + 5}">{escape(label)}</text>')

    summary = f"{len(pulls)} pull requests, {len(merged)} merged, across {len(by_repo)} projects"
    add(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" '
        f'role="img" aria-label="Kirby Kuehl\'s upstream work as an AFL++ status screen: {summary}">'
    )
    add(f"<title>{escape(summary)}</title>")
    style_at = len(out)
    add(f'<rect width="{WIDTH}" height="{HEIGHT}" rx="8" fill="{colors["bg"]}" stroke="{colors["edge"]}"/>')
    add(
        '<text x="423" y="30" text-anchor="middle"><tspan class="y">american fuzzy lop ++</tspan>'
        f'<tspan class="c" dx="8">{{{USER}}}</tspan><tspan class="k" dx="8">(target: upstream)</tspan>'
        '<tspan class="g" dx="8">[explore]</tspan></text>'
    )

    panel(16, 52, 508, 128, "process timing")
    pair(160, 82, "run time", span(min(p.created for p in pulls), now) if pulls else "not started")
    pair(160, 103, "last new find", ago(merged[0].merged, now) if merged else "none yet")
    pair(160, 124, "last target", merged[0].repo if merged else "none", "c")
    rotate(160, 145, "new finds", [clip(p.title, FIND_CHARS) for p in merged[:ROTATE_LINES]] or ["none yet"])
    pair(160, 166, "last saved hang", "none (they get fixed)", "r")

    panel(536, 52, 294, 128, "overall results")
    pair(676, 82, "corpus count", f"{len(pulls)} PRs")
    pair(676, 103, "saved crashes", f"{len(merged)} merged", "g")
    pair(676, 124, "pending", f"{len(opened)} open", "y")
    pair(676, 145, "stability", stability)
    pair(676, 166, "projects", f"{len(by_repo)} repos")

    panel(16, 200, 508, 150, "corpus (upstream)")
    for index, (label, repos, count) in enumerate(rows[:4]):
        y = 230 + 24 * index
        add(f'<text x="32" y="{y}" class="p">{escape(label)}</text>')
        add(f'<text x="104" y="{y}" class="k">{escape(repos)}</text>')
        add(f'<rect class="barbg" x="336" y="{y - 10}" width="140" height="10" rx="2"/>')
        add(f'<rect class="bar grow" x="336" y="{y - 10}" width="{max(4, round(140 * count / top))}" height="10" rx="2"/>')
        add(f'<text x="510" y="{y}" text-anchor="end" class="w">{count}</text>')
    add('<text x="32" y="326" class="p">also</text>')
    add(f'<text x="104" y="326" class="k">{escape(also[0])}</text>')
    add(f'<text x="104" y="342" class="k">{escape(also[1])}</text>')

    panel(536, 200, 294, 150, "map coverage")
    y = 230
    for key, lines in (("os", OS), ("arch", ARCH), ("lang", fit_lines(languages(pulls), LANG_CHARS, 2))):
        for index, line in enumerate(lines):
            if index == 0:
                pair(604, y, key, line)
            else:
                add(f'<text x="614" y="{y}" class="w">{escape(line)}</text>')
            y += 18
        y += 6

    panel(16, 370, 508, 84, "stage progress")
    trying = opened[:ROTATE_LINES]
    rotate(160, 400, "now trying", [clip(p.title, FIND_CHARS) for p in trying] or ["nothing open"])
    rotate(160, 421, "on target", [clip(f"{p.repo} #{p.number}", FIND_CHARS) for p in trying] or ["none"], "c")
    pair(160, 442, "exec speed", "shipping", "g exec")

    panel(536, 370, 294, 84, "findings in depth")
    found = findings(pulls)[:3]
    for index, (label, count) in enumerate(found):
        pair(676, 400 + 21 * index, label, f"{count} PRs", "r")
    if not found:
        pair(676, 400, "titled", "none yet", "k")

    panel(16, 474, 814, 44, "strategy")
    add(
        '<text x="32" y="502" class="k">instrument it<tspan class="c" dx="8">→</tspan><tspan dx="8">fuzz it</tspan>'
        '<tspan class="c" dx="8">→</tspan><tspan dx="8">reverse it</tspan><tspan class="c" dx="8">→</tspan>'
        '<tspan dx="8">fix it upstream</tspan></text>'
    )
    add(f'<text x="814" y="502" text-anchor="end" class="k">refreshed {now:%Y-%m-%d}</text>')
    add(f'<text x="16" y="536" class="g">{escape(TAGLINE)}</text>')
    add(
        f'<text x="830" y="536" text-anchor="end"><tspan class="k">[{escape(LOCATION)}]</tspan>'
        '<tspan class="g blink" dx="8">▊</tspan></text>'
    )
    add("</svg>")

    out.insert(style_at, stylesheet(colors, sorted(rotations)))
    return "\n".join(out) + "\n"


def stylesheet(colors: dict[str, str], rotations: list[int]) -> str:
    c = colors
    cycles = "\n".join(
        f".cyc{n} {{ animation: cyc{n} {ROTATE_SECONDS * n}s infinite; }}\n"
        f"@keyframes cyc{n} {{ 0%, {100 // n - 2}% {{ opacity: 1; }} {100 // n}%, 100% {{ opacity: 0; }} }}"
        for n in rotations
    )
    return f"""<style>
text {{ font-family: ui-monospace, SFMono-Regular, "Cascadia Mono", Consolas, Menlo, monospace; font-size: 13px; fill: {c["text"]}; }}
.k {{ fill: {c["k"]}; }} .w {{ fill: {c["w"]}; font-weight: 700; }} .y {{ fill: {c["y"]}; font-weight: 700; }} .c {{ fill: {c["c"]}; }}
.g {{ fill: {c["g"]}; }} .r {{ fill: {c["r"]}; font-weight: 700; }} .p {{ fill: {c["p"]}; font-weight: 700; }} .lbl {{ fill: {c["c"]}; }}
.box {{ fill: none; stroke: {c["box"]}; }}
.bar {{ fill: {c["g"]}; }} .barbg {{ fill: {c["barbg"]}; }}
.cyc {{ opacity: 0; }}
{cycles}
.blink {{ animation: blink 1.1s steps(1) infinite; }}
@keyframes blink {{ 50% {{ opacity: 0; }} }}
.grow {{ transform-box: fill-box; transform-origin: left; animation: grow 2.2s ease-out both; }}
@keyframes grow {{ from {{ transform: scaleX(0); }} to {{ transform: scaleX(1); }} }}
.exec {{ animation: pulse .9s ease-in-out infinite alternate; }}
@keyframes pulse {{ from {{ opacity: .55; }} to {{ opacity: 1; }} }}
@media (prefers-reduced-motion: reduce) {{ .cyc, .blink, .grow, .exec {{ animation: none; }} .cyc.first {{ opacity: 1; }} }}
</style>"""


def main() -> int:
    pulls = pull_requests()
    now = datetime.now(timezone.utc)
    for name, colors in OUTPUTS.items():
        (ROOT / name).write_text(render(pulls, now, colors), encoding="utf-8", newline="\n")
        print(f"wrote {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

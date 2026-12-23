#!/usr/bin/env python3
"""Render afl.svg: the profile as an AFL++ status screen, from the public pull-request record.

Reads GITHUB_TOKEN (optional, raises the API rate limit). Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

USER = "kkuehl"
OUTPUT = Path(__file__).resolve().parent.parent / "afl.svg"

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

OS = ["windows linux darwin", "android ios"]
ARCH = ["x86 x64 arm64 armbe8"]
LANG = ["c c++ rust go", "python java"]
FINDS = "hangs deadlocks races"
TAGLINE = "builder of security products, offense and defense"
LOCATION = "chicago, il"

# How many characters fit in each column, at the widest monospace font a reader may have.
FIND_CHARS = 41
REPOS_CHARS = 29
ALSO_CHARS = 58


def api(path: str, **params: str) -> dict:
    url = f"https://api.github.com/{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": USER})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def pull_requests() -> list[dict]:
    """Every public pull request the user opened outside their own repositories."""
    found: list[dict] = []
    page = 1
    while True:
        result = api("search/issues", q=f"author:{USER} type:pr -user:{USER}", per_page="100", page=str(page))
        found.extend(result["items"])
        if len(found) >= result["total_count"] or not result["items"] or page == 10:
            return found
        page += 1


def repo_of(pull: dict) -> str:
    return pull["repository_url"].removeprefix("https://api.github.com/repos/")


def fit(words: list[str], limit: int) -> str:
    """As many of `words` as fit in `limit` characters, in order."""
    line = ""
    for word in words:
        candidate = f"{line} {word}".strip()
        if len(candidate) > limit:
            break
        line = candidate
    return line


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def run_time(since: datetime, now: datetime) -> str:
    months = (now.year - since.year) * 12 + now.month - since.month - (now.day < since.day)
    years, months = divmod(months, 12)
    return f"{years} years, {months} months"


def render(created: datetime, pulls: list[dict], now: datetime) -> str:
    merged = sorted(
        (p for p in pulls if p.get("pull_request", {}).get("merged_at")),
        key=lambda p: p["pull_request"]["merged_at"],
        reverse=True,
    )
    by_repo = Counter(repo_of(p) for p in pulls)

    rows = []
    grouped: set[str] = set()
    for label, owners in GROUPS:
        repos = Counter({r: n for r, n in by_repo.items() if r in owners or r.split("/")[0] in owners})
        if not repos:
            continue
        grouped.update(repos)
        names = [SHORT.get(r.split("/")[1], r.split("/")[1]) for r, _ in repos.most_common()]
        rows.append((label, fit(names, REPOS_CHARS), sum(repos.values())))
    rows.sort(key=lambda row: row[2], reverse=True)
    rest = [r.split("/")[1] for r, _ in by_repo.most_common() if r not in grouped]
    rest.sort(key=lambda name: ALSO_FIRST.index(name) if name in ALSO_FIRST else len(ALSO_FIRST))
    also = [fit(rest, ALSO_CHARS // 2), ""]
    also[1] = fit(rest[len(also[0].split()) :], ALSO_CHARS // 2)

    finds = [clip(p["title"], FIND_CHARS) for p in merged[:4]] or ["none yet"]
    last_target = repo_of(merged[0]) if merged else "none"
    top = max((count for _, _, count in rows), default=1)

    out: list[str] = []
    add = out.append

    def pair(x: int, y: int, key: str, value: str, cls: str = "w") -> None:
        add(f'<text x="{x}" y="{y}" text-anchor="end" class="k">{escape(key)} :</text>')
        add(f'<text x="{x + 10}" y="{y}" class="{cls}">{escape(value)}</text>')

    def panel(x: int, y: int, width: int, height: int, label: str) -> None:
        add(f'<rect class="box" x="{x}" y="{y}" width="{width}" height="{height}"/>')
        add(f'<rect x="{x + 12}" y="{y - 8}" width="{len(label) * 8 + 14}" height="16" fill="#0d1117"/>')
        add(f'<text class="lbl" x="{x + 18}" y="{y + 5}">{escape(label)}</text>')

    summary = f"{len(pulls)} pull requests, {len(merged)} merged, across {len(by_repo)} projects"
    add(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="846" height="418" viewBox="0 0 846 418" role="img" '
        f'aria-label="Kirby Kuehl\'s upstream work as an AFL++ status screen: {summary}">'
    )
    add(f"<title>{escape(summary)}</title>")
    add(
        """<style>
text { font-family: ui-monospace, SFMono-Regular, "Cascadia Mono", Consolas, Menlo, monospace; font-size: 13px; fill: #c9d1d9; }
.k { fill: #8b949e; } .w { fill: #f0f6fc; font-weight: 700; } .y { fill: #e3b341; font-weight: 700; } .c { fill: #56d4dd; }
.g { fill: #3fb950; } .r { fill: #ff7b72; font-weight: 700; } .p { fill: #d2a8ff; font-weight: 700; } .lbl { fill: #56d4dd; }
.box { fill: none; stroke: #6e7681; }
.bar { fill: #3fb950; } .barbg { fill: #21262d; }
.cyc { opacity: 0; animation: cyc CYCLEs infinite; }
@keyframes cyc { 0%, SHOW% { opacity: 1; } HIDE%, 100% { opacity: 0; } }
.blink { animation: blink 1.1s steps(1) infinite; }
@keyframes blink { 50% { opacity: 0; } }
.grow { transform-box: fill-box; transform-origin: left; animation: grow 2.2s ease-out both; }
@keyframes grow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
.exec { animation: pulse .9s ease-in-out infinite alternate; }
@keyframes pulse { from { opacity: .55; } to { opacity: 1; } }
@media (prefers-reduced-motion: reduce) { .cyc, .blink, .grow, .exec { animation: none; } .cyc.first { opacity: 1; } }
</style>""".replace("CYCLE", str(4 * len(finds)))
        .replace("SHOW", str(100 // len(finds) - 2))
        .replace("HIDE", str(100 // len(finds)))
    )
    add('<rect width="846" height="418" rx="8" fill="#0d1117" stroke="#30363d"/>')
    add(
        '<text x="423" y="30" text-anchor="middle"><tspan class="y">american fuzzy lop ++</tspan>'
        f'<tspan class="c" dx="8">{{{USER}}}</tspan><tspan class="k" dx="8">(target: upstream)</tspan>'
        '<tspan class="g" dx="8">[explore]</tspan></text>'
    )

    panel(16, 52, 508, 104, "process timing")
    pair(160, 82, "run time", run_time(created, now))
    add(f'<text x="160" y="104" text-anchor="end" class="k">last new find :</text>')
    for index, title in enumerate(finds):
        add(f'<text x="170" y="104" class="w cyc{' first' if index == 0 else ''}" style="animation-delay:{4 * index}s">{escape(title)}</text>')
    pair(160, 126, "last target", last_target, "c")
    pair(160, 146, "last saved hang", "none (they get fixed)", "r")

    panel(536, 52, 294, 104, "overall results")
    pair(676, 82, "pull requests", str(len(pulls)))
    pair(676, 104, "merged", str(len(merged)), "g")
    pair(676, 126, "projects", str(len(by_repo)))
    pair(676, 146, "exec speed", "shipping", "g exec")

    panel(16, 176, 508, 150, "corpus (upstream)")
    for index, (label, repos, count) in enumerate(rows[:4]):
        y = 206 + 24 * index
        add(f'<text x="32" y="{y}" class="p">{escape(label)}</text>')
        add(f'<text x="104" y="{y}" class="k">{escape(repos)}</text>')
        add(f'<rect class="barbg" x="336" y="{y - 10}" width="140" height="10" rx="2"/>')
        add(f'<rect class="bar grow" x="336" y="{y - 10}" width="{max(4, round(140 * count / top))}" height="10" rx="2"/>')
        add(f'<text x="510" y="{y}" text-anchor="end" class="w">{count}</text>')
    add('<text x="32" y="302" class="p">also</text>')
    add(f'<text x="104" y="302" class="k">{escape(also[0])}</text>')
    add(f'<text x="104" y="318" class="k">{escape(also[1])}</text>')

    panel(536, 176, 294, 150, "map coverage")
    y = 206
    for key, lines, cls in (("os", OS, "w"), ("arch", ARCH, "w"), ("lang", LANG, "w"), ("finds", [FINDS], "r")):
        for index, line in enumerate(lines):
            if index == 0:
                pair(604, y, key, line, cls)
            else:
                add(f'<text x="614" y="{y}" class="{cls}">{escape(line)}</text>')
            y += 18
        y += 6

    panel(16, 346, 814, 44, "strategy")
    add(
        '<text x="32" y="374" class="k">instrument it<tspan class="c" dx="8">→</tspan><tspan dx="8">fuzz it</tspan>'
        '<tspan class="c" dx="8">→</tspan><tspan dx="8">reverse it</tspan><tspan class="c" dx="8">→</tspan>'
        '<tspan dx="8">fix it upstream</tspan></text>'
    )
    add(f'<text x="16" y="408" class="g">{escape(TAGLINE)}</text>')
    add(
        f'<text x="830" y="408" text-anchor="end"><tspan class="k">[{escape(LOCATION)}]</tspan>'
        '<tspan class="g blink" dx="8">▊</tspan></text>'
    )
    add("</svg>")
    return "\n".join(out) + "\n"


def main() -> int:
    user = api(f"users/{USER}")
    created = datetime.fromisoformat(user["created_at"].replace("Z", "+00:00"))
    svg = render(created, pull_requests(), datetime.now(timezone.utc))
    OUTPUT.write_text(svg, encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Self-contained HTML report for one ``ftlbench run`` experiment.

The rows consumed here are recorded by the managed runner: one row per measured
trial, each carrying the network result plus the candidate, repetition, trial
label, and run order. Every number the report states comes from the shared
statistics output of :func:`ftlbench.reporting.statistics.analyze`, including
the per-trial observations drawn in Figure 1a; this module only lays it out.
Rows are read directly only to list the trial records.

``render_report`` writes a dependency-free page whose six numbered sections
are results, trial timelines, paired differences, wire overhead, conditions
and reproduction, each opening on a figure or a table. Recorded detail that is
not part of the comparison - trial records, the generated workload, the
resolved spec, provenance and the method notes - stays in lettered appendices,
so nothing recorded is lost but none of it is in the way. Every figure except
the timeline explorer (Figure 2b) is static SVG that reads without JavaScript;
the explorer is drawn by ``assets/report.js``, inlined with its data, and the
same script links trials in Figures 1a and 2a to it.
"""
from __future__ import annotations

from functools import cache
import html
from importlib import resources
import json
import math
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import quote

from ftlbench.metrics import metric as metric_definition
from ftlbench.reporting.timeline import PHASE_FIELDS
from ftlbench.reporting.statistics import succeeded

_SAFE_CAPTURE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")

_MAX_CELL_TEXT = 2000


@cache
def _asset(name: str) -> str:
    return (resources.files("ftlbench.reporting") / "assets" / name).read_text(encoding="utf-8")


def _sanitize(value: Any) -> Any:
    """Return a JSON-safe copy: non-finite floats become null, extras become text."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return str(value)


def _embed(value: Any) -> str:
    """Serialize ``value`` so it cannot terminate the surrounding script block."""
    text = json.dumps(_sanitize(value), ensure_ascii=False, separators=(",", ":"))
    return (
        text.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


# --------------------------------------------------------------------------
# Value helpers
# --------------------------------------------------------------------------

def _number(value: Any) -> float | None:
    """Finite recorded number, or None. Booleans and non-numbers stay missing."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return float(value)
    if isinstance(value, float) and math.isfinite(value):
        return value
    return None


def _integer(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _capture_href(value: Any) -> str | None:
    """Percent-encoded href for a trusted generated relative capture path.

    Anything with a scheme, absolute root, parent segment, backslash, control
    character or unexpected byte is refused rather than linked.
    """
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    if value.startswith("/") or "\\" in value or ":" in value:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    if not _SAFE_CAPTURE.match(value):
        return None
    segments = value.split("/")
    if any(segment in (".", "..") for segment in segments):
        return None
    return "/".join(quote(segment, safe="") for segment in segments)


# --------------------------------------------------------------------------
# Presentation helpers
# --------------------------------------------------------------------------

def _esc(value: Any) -> str:
    """HTML-escaped text for one recorded value."""
    if value is None:
        return "not recorded"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        if not math.isfinite(value):
            return "not recorded"
        return repr(value)
    text = str(value)
    return html.escape(text, quote=True)


def _escaped_text(value: str, limit: int = _MAX_CELL_TEXT) -> str:
    text = value if len(value) <= limit else value[:limit] + "…"
    return html.escape(text, quote=True)


def _quantity(value: Any, unit: str, tight: bool = False) -> str:
    """Recorded number with its unit, or an honest 'not recorded'."""
    number = _number(value)
    if number is None:
        return "not recorded"
    text = f"{number:,.0f}" if number.is_integer() else f"{number:g}"
    return f"{text}{unit}" if tight else f"{text} {unit}"


def _format_size(value: float | None) -> str:
    """Short human size; the unit is always shown."""
    if value is None:
        return "not recorded"
    number = float(value)
    if number >= 1e9:
        return f"{number / 1e9:.2f} GB"
    if number >= 1e6:
        return f"{number / 1e6:.2f} MB"
    if number >= 1e3:
        return f"{number / 1e3:.2f} kB"
    return f"{number:,.0f} byte" + ("s" if number != 1 else "")


_SIZE_UNITS = ((1e9, "GB"), (1e6, "MB"), (1e3, "kB"), (1.0, "bytes"))


def _size_unit(magnitude: float) -> tuple[float, str]:
    """Divisor and unit that keep a byte count of this magnitude to few digits."""
    for factor, unit in _SIZE_UNITS:
        if magnitude >= factor:
            return factor, unit
    return 1.0, "bytes"


def _plural(count: int, noun: str) -> str:
    """Recorded count with its noun, pluralized without parenthetical clutter."""
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _exact_bytes(value: float | None) -> str:
    """Human size plus the exact recorded byte count."""
    if value is None:
        return "not recorded"
    return f"{_format_size(value)} ({float(value):,.0f} bytes)"


def _format_rate(value: float | None) -> str:
    if value is None:
        return "not recorded"
    return f"{_format_size(value)}/s"


def _format_link_rate(value: float | None) -> str:
    if value is None:
        return "not recorded"
    return f"{_format_rate(value)} ({value * 8 / 1e6:.2f} Mbit/s)"


def _format_seconds(value: float | None) -> str:
    if value is None:
        return "not recorded"
    text = f"{value:.3f} s"
    return f"{text} ({value * 1000:,.0f} ms)" if 0 < value < 1 else text


_RATE_UNITS = ((1e9, "GB/s"), (1e6, "MB/s"), (1e3, "kB/s"), (1.0, "B/s"))


def _rate_unit(magnitude: float) -> tuple[float, str]:
    """Divisor and unit that keep a byte rate of this magnitude to few digits."""
    for factor, unit in _RATE_UNITS:
        if magnitude >= factor:
            return factor, unit
    return 1.0, "B/s"


_MINUS = "\u2212"


def _scaled_number(
    value: float, factor: float, signed: bool = False, decimals: int | None = None
) -> str:
    """Scaled number with a typographic minus, and an explicit plus when signed."""
    sign = "+" if signed else ""
    if decimals is None:
        decimals = 1 if factor > 1 else 0
    return f"{value / factor:{sign},.{decimals}f}".replace("-", _MINUS)


def _scaled_rate(value: float, factor: float, unit: str, signed: bool = False) -> str:
    return f"{_scaled_number(value, factor, signed)} {unit}"


def _signed_rate(value: float | None) -> str:
    if value is None:
        return "not recorded"
    factor, unit = _rate_unit(abs(value))
    return _scaled_rate(value, factor, unit, signed=True)


def _range_text(
    low: float | None, high: float | None, factor: float | None = None, unit: str = "",
    signed: bool = False,
) -> str | None:
    """Interval as ``low – high unit`` in one shared unit, or None when a bound is missing."""
    if low is None or high is None:
        return None
    if factor is None:
        factor, unit = _rate_unit(max(abs(low), abs(high)))
    signed = signed or low < 0 or high < 0
    return (
        f"{_scaled_number(low, factor, signed)} – "
        f"{_scaled_number(high, factor, signed)} {unit}"
    )


def _axis_ticks(maximum: float, target: int = 5) -> list[float]:
    """Ticks from zero to at least ``maximum``, stepping by 1, 2, 2.5 or 5 x 10^k."""
    if not maximum > 0:
        return [0.0, 1.0]
    step = magnitude = 10.0 ** math.floor(math.log10(maximum / target))
    for multiple in (1, 2, 2.5, 5, 10):
        step = magnitude * multiple
        if maximum / target <= step:
            break
    return [step * index for index in range(int(math.ceil(maximum / step)) + 1)]


def _tick_text(value: float, step: float) -> str:
    """Tick label with just enough decimals to tell every multiple of ``step`` apart."""
    decimals = next(
        (places for places in range(4) if abs(step * 10**places - round(step * 10**places)) < 1e-6), 3
    )
    return f"{value:,.{decimals}f}".replace("-", _MINUS)


def _table(
    headers: list[str], rows: list[list[str]], caption: str = "", align: str = "", key: str = "",
) -> str:
    """Static scrollable table; every cell is pre-escaped or deliberately generated markup.

    ``align`` carries one character per column: ``n`` right-aligns a numeric
    column, ``k`` keeps a short left-aligned column on one line, and anything
    else lets the column wrap. The caption sits outside the scroll box, so it
    wraps to the text column even when the table itself is wider and scrolls;
    ``key`` ties the two together for assistive technology.
    """
    styles = {"n": ' class="num"', "k": ' class="keep"'}
    classes = [
        styles.get(align[index], "") if index < len(align) else ""
        for index in range(len(headers))
    ]
    head = "".join(
        f'<th scope="col"{classes[index]}>{header}</th>'
        for index, header in enumerate(headers)
    )
    body = []
    for row in rows:
        cells = "".join(
            f"<td{classes[index] if index < len(classes) else ''}>{cell}</td>"
            for index, cell in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    described = ""
    caption_html = ""
    if caption:
        identifier = f"{key or 'table'}-caption"
        caption_html = f'<p class="caption" id="{identifier}">{caption}</p>'
        described = f' aria-describedby="{identifier}"'
    return (
        f'{caption_html}<div class="scroll"><table{described}>'
        f"<thead><tr>{head}</tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


def _term(text: str, meaning: str) -> str:
    """Jargon underlined, with its plain meaning shown on hover; both are trusted literals."""
    return f'<span class="term" title="{html.escape(meaning, quote=True)}">{text}</span>'


def _candidate(protocol: Any, order: list[str]) -> str:
    """Candidate name behind a dot in its timeline-explorer colour, which report.js assigns by configured order."""
    if protocol not in order:
        return _esc(protocol)
    return f'<span class="cand series-{order.index(protocol) % 6}">{_esc(protocol)}</span>'


# --------------------------------------------------------------------------
# Shared statistics view
# --------------------------------------------------------------------------

class _Analysis:
    """Read-only view of one scenario in the shared statistics output."""

    def __init__(self, statistics: Mapping[str, Any], scenario: str | None) -> None:
        if not isinstance(statistics, Mapping):
            raise ValueError("statistics must be a mapping")
        self.confidence = _number(statistics.get("confidence"))
        self.resamples = _integer(statistics.get("resamples"))
        self.seed = _integer(statistics.get("seed"))
        entries = {}
        for key in ("candidates", "summaries", "comparisons"):
            value = statistics.get(key)
            if not isinstance(value, list):
                raise ValueError(f"statistics {key} must be a list")
            entries[key] = [entry for entry in value if isinstance(entry, Mapping)]
        # Per-file delivery times: absent before the delivery pipeline, so optional.
        deliveries = statistics.get("deliveries")
        entries["deliveries"] = [
            entry for entry in (deliveries if isinstance(deliveries, list) else [])
            if isinstance(entry, Mapping)
        ]
        scenarios = {entry.get("scenario") for entry in entries["candidates"]}
        if len(scenarios) > 1:
            if scenario not in scenarios:
                raise ValueError("statistics hold several scenarios and none matches the spec name")
            entries = {
                key: [entry for entry in value if entry.get("scenario") == scenario]
                for key, value in entries.items()
            }
        self.candidates: dict[str, Mapping[str, Any]] = {
            entry["candidate"]: entry for entry in entries["candidates"]
        }
        self._summaries = {
            (entry["candidate"], entry["metric"]): entry for entry in entries["summaries"]
        }
        self.goodput_comparisons = [
            entry for entry in entries["comparisons"] if entry.get("metric") == "goodput_Bps"
        ]
        self.deliveries = entries["deliveries"]

    def summary(self, candidate: str, metric: str) -> Mapping[str, Any]:
        return self._summaries.get((candidate, metric), {})

    def value(self, candidate: str, metric: str, field: str = "mean") -> float | None:
        return _number(self.summary(candidate, metric).get(field))

    def count(self, candidate: str, metric: str) -> int:
        return _integer(self.summary(candidate, metric).get("n")) or 0

    @property
    def ci_label(self) -> str:
        if self.confidence is None:
            return "CI"
        return f"{self.confidence * 100:g}% CI"

    @property
    def interval_name(self) -> str:
        if self.confidence is None:
            return "interval"
        return f"{self.confidence * 100:g}% interval"


def _scenario(spec: Mapping[str, Any]) -> str | None:
    name = spec.get("name")
    return name if isinstance(name, str) and name else None


def _trial_list(trials: Any) -> list[int]:
    if not isinstance(trials, list):
        return []
    return [trial for trial in trials if _integer(trial) is not None]


# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

_STYLE = """
:root {
  color-scheme: light dark;
  --paper: #ffffff; --ink: #15191e; --muted: #5c6874; --rule: #d7dde3; --grid: #eaeef2;
  --mark: #1f5c99; --mark-soft: #b9d0e6; --flag: #9b3b28; --ok: #1b6b3e; --hover: #f1f5f9;
  --code: #f5f7f9; --band: #fafbfc; --setup: #c3cbd3; --tail: #e8b4a8; --shadow: rgba(21, 25, 30, .22);
  --series-0: #1f5c99; --series-1: #c96a12; --series-2: #1a8a6e; --series-3: #7b4bb0;
  --series-4: #b5357a; --series-5: #6b7580;
}
* { box-sizing: border-box; }
html { scroll-padding-top: 1.5rem; }
@media (prefers-reduced-motion: no-preference) { html { scroll-behavior: smooth; } }
body {
  margin: 0; background: var(--paper); color: var(--ink);
  font: 15.5px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-variant-numeric: tabular-nums; -webkit-text-size-adjust: 100%;
}
.page {
  display: grid; grid-template-columns: 11.5rem minmax(0, 52rem);
  gap: clamp(1.5rem, 4vw, 3.5rem); max-width: 72rem; margin: 0 auto;
  padding: 2.5rem clamp(1rem, 4vw, 2rem) 4rem;
}
.skip { position: absolute; left: -9999px; }
.skip:focus { position: static; display: inline-block; margin: .5rem; }
.toc { position: sticky; top: 2.5rem; align-self: start; font-size: .88rem; }
.toc-head { margin: 0 0 .35rem; font-size: .7rem; letter-spacing: .1em;
  text-transform: uppercase; color: var(--muted); }
.toc ol { counter-reset: entry; list-style: none; margin: 0 0 1.4rem; padding: 0; }
.toc li { counter-increment: entry; margin: .2rem 0; }
.toc li::before { content: counter(entry) " "; color: var(--muted); }
.toc ol.appendix li::before { content: counter(entry, upper-alpha) " "; }
.toc a { color: var(--ink); text-decoration: none;
  border-bottom: 1px solid transparent; }
.toc a:hover, .toc a:focus { color: var(--mark); border-bottom-color: var(--mark); }
.toc a.current { color: var(--mark); }
.toc li:has(a.current)::before { color: var(--mark); }
.kicker { margin: 0; font-size: .72rem; letter-spacing: .11em; text-transform: uppercase;
  color: var(--muted); }
h1 { margin: .35rem 0 .5rem; font-size: 1.6rem; line-height: 1.25; font-weight: 600;
  letter-spacing: -.01em; }
.meta { margin: 0; color: var(--muted); font-size: .9rem; }
.notice { margin: 1.2rem 0 0; border-left: 3px solid var(--flag); background: var(--band);
  padding: .55rem .85rem; font-size: .9rem; }
.notice p { margin: .25rem 0; }
section { margin-top: 3.4rem; scroll-margin-top: 1.2rem; }
h2 { margin: 0 0 .5rem; padding-top: 1.1rem; border-top: 1px solid var(--rule);
  font-size: 1.3rem; line-height: 1.3; font-weight: 600; letter-spacing: -.005em; }
h2 .num { display: inline-block; min-width: 1.9rem; color: var(--mark); font-weight: 600; }
.lede { margin: 0 0 1.6rem; max-width: 44rem; font-size: .98rem; }
h3 { margin: 1.8rem 0 .5rem; font-size: .98rem; }
p { margin: .7rem 0; }
.note, .small { color: var(--muted); font-size: .86rem; max-width: 44rem; }
.label { color: var(--ink); font-weight: 600; }
.term { text-decoration: underline dotted var(--muted); text-underline-offset: .2em; cursor: help; }
.cand { white-space: nowrap; }
.cand::before { content: ""; display: inline-block; width: .6rem; height: .6rem; margin-right: .45rem;
  border-radius: 50%; background: var(--muted); }
.cand.series-0::before { background: var(--series-0); }
.cand.series-1::before { background: var(--series-1); }
.cand.series-2::before { background: var(--series-2); }
.cand.series-3::before { background: var(--series-3); }
.cand.series-4::before { background: var(--series-4); }
.cand.series-5::before { background: var(--series-5); }
figure { margin: 0 0 2.4rem; }
/* Paper-coloured covers scroll with the content and hide the edge shadows until there is more to scroll to. */
.figure-scroll, .scroll { overflow-x: auto;
  background: linear-gradient(to right, var(--paper) 40%, transparent) left / 2rem 100% no-repeat local,
    linear-gradient(to left, var(--paper) 40%, transparent) right / 2rem 100% no-repeat local,
    radial-gradient(farthest-side at 0 50%, var(--shadow), transparent) left / .7rem 100% no-repeat scroll,
    radial-gradient(farthest-side at 100% 50%, var(--shadow), transparent) right / .7rem 100% no-repeat scroll; }
svg.chart { display: block; width: 100%; min-width: 620px; max-width: 780px; height: auto; }
svg.chart text { font-family: inherit; font-variant-numeric: tabular-nums; }
.trial-mark, .trial-row { cursor: pointer; }
.trial-row:hover .row-hit, .trial-row:focus-visible .row-hit, .trial-row.pinned .row-hit { fill: var(--grid); }
.trial-row:focus, .trial-mark:focus:not(:focus-visible) { outline: none; }
.trial-row.pinned .row-hit { stroke: var(--mark); stroke-width: 1; }
.explorer-controls { display: flex; flex-wrap: wrap; gap: .5rem 1.4rem; align-items: center;
  margin: .2rem 0 .7rem; font-size: .84rem; }
.explorer-controls .group { display: inline-flex; align-items: center; gap: .45rem; }
.explorer-controls .name { color: var(--muted); }
.segmented { display: inline-flex; border: 1px solid var(--rule); border-radius: 4px; }
.segmented label { position: relative; padding: .12rem .6rem; cursor: pointer; }
.segmented label + label { border-left: 1px solid var(--rule); }
.segmented input { position: absolute; opacity: 0; pointer-events: none; }
.segmented label:has(input:checked) { background: var(--mark); color: var(--paper); }
.segmented label:has(input:focus-visible) { outline: 2px solid var(--mark); outline-offset: 1px; }
.chip { display: inline-flex; align-items: center; gap: .3rem; cursor: pointer; }
.swatch { display: inline-block; width: .8rem; height: .22rem; border-radius: 1px; }
.explorer-controls button, .explorer-controls select { font: inherit; color: var(--ink);
  background: var(--paper); border: 1px solid var(--rule); border-radius: 4px; padding: .1rem .5rem; }
.explorer-controls button:disabled { color: var(--muted); }
.explorer-plot { position: relative; overflow-x: auto; }
.explorer-plot svg { display: block; width: 100%; min-width: 620px; max-width: 780px; height: auto;
  touch-action: pan-y; user-select: none; }
.explorer-plot svg text { font-family: inherit; font-variant-numeric: tabular-nums; }
.explorer-plot .trace { fill: none; stroke-width: 1.5; stroke-linejoin: round; }
.explorer-plot .trace.failed { stroke-dasharray: 1 3; stroke-linecap: round; }
.explorer-plot svg.focusing .trace { opacity: .18; }
.explorer-plot svg.focusing .trace.hot { opacity: 1; stroke-width: 2.6; }
.explorer-tip { position: absolute; pointer-events: none; background: var(--paper);
  border: 1px solid var(--rule); border-radius: 3px; padding: .25rem .5rem; font-size: .78rem;
  line-height: 1.4; white-space: nowrap; box-shadow: 0 2px 6px rgba(0, 0, 0, .12); }
.explorer-readout { min-height: 2.6em; margin: .4rem 0 0; font-size: .84rem; max-width: 44rem; }
figcaption, .caption { text-align: left; color: var(--muted); font-size: .84rem;
  line-height: 1.5; max-width: 44rem; }
figcaption, .caption { padding: 0 0 .8rem; margin: 0; }
.scroll { margin-bottom: 2.4rem; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; margin: 0; }
th, td { padding: .45rem .7rem; text-align: left; vertical-align: baseline; }
tbody tr:hover td { background: var(--hover); }
thead th { border-bottom: 1px solid var(--ink); color: var(--muted); font-weight: 600;
  font-size: .8rem; letter-spacing: .01em; white-space: nowrap; vertical-align: bottom; }
tbody tr + tr td { border-top: 1px solid var(--grid); }
th.num, td.num { text-align: right; white-space: nowrap; }
th.keep, td.keep { white-space: nowrap; }
thead th.num, thead th.keep { white-space: normal; }
th:first-child, td:first-child { padding-left: .35rem; }
th:last-child, td:last-child { padding-right: .35rem; }
.facts { display: grid; grid-template-columns: max-content minmax(0, 1fr);
  gap: .35rem 1.4rem; margin: 0; font-size: .92rem; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; }
.band { display: grid; grid-template-columns: repeat(auto-fit, minmax(19rem, 1fr)); gap: .4rem;
  margin: .9rem 0 0; font-size: .84rem; }
.band div { border: 1px solid var(--rule); border-radius: 4px; background: var(--band);
  padding: .3rem .7rem; }
.band dt { color: var(--muted); font-size: .68rem; letter-spacing: .09em; text-transform: uppercase; }
.band dt .hint { margin-left: .4rem; letter-spacing: 0; text-transform: none; font-size: .74rem; }
.band dd { margin: 0; }
details { border-top: 1px solid var(--rule); padding: .7rem 0; }
details > summary { cursor: pointer; font-weight: 600; font-size: .94rem; }
details > summary:hover { color: var(--mark); }
details[open] > summary { margin-bottom: .9rem; }
details details { border: 0; padding: .5rem 0 0; }
details.values { border: 0; padding: 0 0 1.5rem; }
details.values > summary { color: var(--muted); font-weight: 400; font-size: .86rem; }
.appendix-body { scroll-margin-top: 3.2rem; }
pre { overflow-x: auto; background: var(--code); border-radius: 3px; padding: .7rem .8rem;
  margin: .6rem 0; font-size: .82rem; line-height: 1.45; }
.copyable { position: relative; }
.copyable pre { padding-right: 5.5rem; }
.copy { position: absolute; top: .45rem; right: .45rem; font: inherit; font-size: .78rem;
  color: var(--ink); background: var(--paper); border: 1px solid var(--rule); border-radius: 4px;
  padding: .1rem .6rem; cursor: pointer; }
.copy:hover { border-color: var(--mark); color: var(--mark); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .95em; }
a { color: var(--mark); }
.muted { color: var(--muted); }
.flag { color: var(--flag); font-size: .8rem; }
.good { color: var(--ok); }
.bad { color: var(--flag); }
.empty { color: var(--muted); font-size: .9rem; }
.page-foot { margin-top: 3rem; padding-top: .9rem; border-top: 1px solid var(--rule);
  color: var(--muted); font-size: .82rem; }
@media (max-width: 60rem) {
  .page { grid-template-columns: minmax(0, 1fr); }
  .toc { position: static; border-bottom: 1px solid var(--rule); padding-bottom: .8rem; }
  .toc ol { margin-bottom: .8rem; }
  .facts { grid-template-columns: minmax(0, 1fr); gap: .1rem; }
  .facts dd { margin-bottom: .6rem; }
}
@media print {
  .toc, .skip { display: none; }
  .page { display: block; max-width: none; padding: 0; }
  section, details { break-inside: avoid; }
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #10141a; --ink: #e7ecf1; --muted: #97a3ae; --rule: #2a323b; --grid: #232b33;
    --mark: #6aa9e0; --mark-soft: #2f4a64; --flag: #e79a8c; --ok: #79cf9f; --hover: #18202a;
    --code: #1a212a; --band: #171e26; --setup: #46515c; --tail: #6e3a30; --shadow: rgba(0, 0, 0, .55);
    --series-0: #6aa9e0; --series-1: #e89a4c; --series-2: #52c2a2; --series-3: #b18ae0;
    --series-4: #e27bb4; --series-5: #a3adb7;
  }
  thead th { border-bottom-color: var(--muted); }
}
"""


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _trial_view(row: Mapping[str, Any]) -> dict[str, Any]:
    """Prepared display data for one recorded trial row."""
    capture = row.get("capture")
    href = _capture_href(capture)
    if href is not None and isinstance(capture, str):
        link = html.escape(href, quote=True)
        capture_html = f'<a href="{link}">{_escaped_text(capture)}</a>'
    elif capture in (None, ""):
        capture_html = '<span class="muted">not captured</span>'
    else:
        capture_html = (
            f'<span class="bad">{_escaped_text(str(capture))}</span>'
            ' <span class="muted">(unusable path, not linked)</span>'
        )
    success = succeeded(row)
    if success:
        error_html = '<span class="muted">none</span>'
    else:
        recorded = []
        error = row.get("error")
        if isinstance(error, str) and error.strip():
            recorded.append(error.strip())
        infrastructure = row.get("infrastructure_error")
        if isinstance(infrastructure, str) and infrastructure.strip():
            if infrastructure.strip() != error:
                recorded.append(f"infrastructure: {infrastructure.strip()}")
        if recorded:
            error_html = f'<span class="bad">{_escaped_text(" | ".join(recorded))}</span>'
        else:
            error_html = '<span class="bad">failed with no recorded error</span>'
    return {
        "candidate": row.get("candidate"),
        "success": success,
        "trial": _integer(row.get("trial")),
        "elapsed": _number(row.get("elapsed_s")),
        "goodput": _number(row.get("goodput_Bps")),
        "capture_html": capture_html,
        "error_html": error_html,
    }


# Plain meanings of the report's jargon, shown on hover wherever the term appears. Metric meanings
# come from the metric catalog (ftlbench.metrics); these are the statistical terms.
_IQR_MEANING = "The middle half of the trials: from the 25th to the 75th percentile."
_INTERVAL_MEANING = (
    "Bootstrap range for the mean over the repetitions. Wider means the trials disagreed more; "
    "it is exploratory, not a significance test."
)
_TUKEY_MEANING = (
    "A standard outlier rule: more than 1.5 interquartile ranges beyond the quartiles (Appendix E)."
)
_BETTER = {"higher": " Higher is better.", "lower": " Lower is better.", None: ""}


def _meaning(key: str) -> str:
    """The catalog meaning of metric ``key``, with which direction is better when the catalog says."""
    definition = metric_definition(key)
    return definition.meaning + _BETTER[definition.better]


def _comparison_table(
    analysis: _Analysis, order: list[str], repetitions: int | None, incomplete: bool,
) -> str:
    """One row per configured candidate, with each column's unit stated once in its header."""
    rates = [
        value for candidate in analysis.candidates
        for field in ("mean", "median", "q3", "ci_high")
        if (value := analysis.value(candidate, "goodput_Bps", field)) is not None
    ]
    sizes = [
        value for candidate in analysis.candidates
        if (value := analysis.value(candidate, "total_wire_bytes")) is not None
    ]
    rate_factor, rate_unit = _rate_unit(max(rates)) if rates else (1.0, "B/s")
    size_factor, size_unit = _size_unit(max(sizes)) if sizes else (1.0, "bytes")

    missing = '<span class="muted">not run</span>'
    unmeasured = '<span class="muted">none verified</span>'
    dash = '<span class="muted">&ndash;</span>'
    rows = []
    for protocol in order:
        record = analysis.candidates.get(protocol)
        if record is None:
            rows.append([
                f'{_candidate(protocol, order)} <span class="flag">not run</span>',
                "0 / 0", missing, missing, missing, missing, missing, missing,
            ])
            continue
        trials = _integer(record.get("trials_total")) or 0
        verified = _integer(record.get("trials_ok")) or 0
        failed = trials - verified
        goodput = analysis.summary(protocol, "goodput_Bps")
        outliers = _trial_list(goodput.get("outlier_trials"))
        name = _candidate(protocol, order)
        flags = []
        if repetitions is not None and trials < repetitions:
            flags.append(f"{trials} of {repetitions} repetitions")
        if failed:
            flags.append(f"{failed} failed")
        if outliers:
            listed = ", ".join(str(trial) for trial in outliers)
            flags.append(f"outlier trial{'s' if len(outliers) > 1 else ''} {listed}")
        if flags:
            name += f' <span class="flag">{_esc("; ".join(flags))}</span>'
        count = f"{verified} / {trials}"
        mean = analysis.value(protocol, "goodput_Bps")
        if mean is None:
            median_cell = quartiles = mean_cell = unmeasured
            interval = dash
        else:
            median_cell = "<strong>" + _esc(_scaled_number(
                analysis.value(protocol, "goodput_Bps", "median"), rate_factor)) + "</strong>"
            quartiles = _esc(
                _range_text(analysis.value(protocol, "goodput_Bps", "q1"),
                            analysis.value(protocol, "goodput_Bps", "q3"), rate_factor, "")
                or "not computed"
            ).strip()
            mean_cell = _esc(_scaled_number(mean, rate_factor))
            if analysis.count(protocol, "goodput_Bps") < 2:
                interval = '<span class="muted">n &lt; 2</span>'
            else:
                interval = _esc(
                    _range_text(analysis.value(protocol, "goodput_Bps", "ci_low"),
                                analysis.value(protocol, "goodput_Bps", "ci_high"),
                                rate_factor, "")
                    or "not computed"
                ).strip()
        elapsed_mean = analysis.value(protocol, "elapsed_s")
        elapsed = unmeasured if elapsed_mean is None else f"{elapsed_mean:,.3f}"
        wire_mean = analysis.value(protocol, "total_wire_bytes")
        wire = (
            '<span class="muted">not captured</span>' if wire_mean is None
            else _esc(_scaled_number(wire_mean, size_factor, decimals=2))
        )
        rows.append([name, count, median_cell, quartiles, mean_cell, interval, elapsed, wire])
    headers = [
        "Candidate", "Verified / trials",
        f"Median {_term('goodput', _meaning('goodput_Bps'))} ({rate_unit})",
        _term("Interquartile range", _IQR_MEANING),
        f"Mean {_term('goodput', _meaning('goodput_Bps'))} ({rate_unit})",
        f"Mean {_term(_esc(analysis.ci_label), _INTERVAL_MEANING)}",
        _term("Mean time", _meaning("elapsed_s")) + " (s)",
        _term("Wire bytes", _meaning("total_wire_bytes")) + f" ({size_unit})",
    ]
    caption = (
        f'<span class="label">Table 1.</span> Per-candidate goodput over verified trials, in '
        "configured order. Not a ranking; intervals are unadjusted across candidates. Outlier "
        f"trials lie outside the {_term('Tukey fences', _TUKEY_MEANING)} and stay in every mean."
    )
    if incomplete:
        caption += " Provisional: the experiment is incomplete."
    return _table(headers, rows, caption, align="lnnnnnnn", key="table-1")


_DELIVERY_TIMES = (
    ("from_start", "From start"), ("from_arrival", "From arrival"),
    ("from_first_packet", "From first packet"), ("transfer", "Transfer"),
)
# Stacked parts of one delivery bar: (fill, legend label).
_DELIVERY_PARTS = {
    "startup": ("setup", "start-up"),
    "waiting": ("tail", "before the file's first packet"),
    "transfer": ("mark", "moving the file"),
    "unsplit": ("mark-soft", "not separable (one stream)"),
}
_DELIVERY_BAR = 12
_DELIVERY_STEP = 19
_DELIVERY_HEADER = 20


def _delivery_records(analysis: _Analysis, order: list[str], spec: Mapping[str, Any]):
    """Delivery summaries keyed by (candidate, workload path), candidates in order, and file sizes."""
    records: dict[tuple[str, str], Mapping[str, Any]] = {}
    for record in analysis.deliveries:
        candidate, path = record.get("candidate"), record.get("workload_path")
        if isinstance(candidate, str) and isinstance(path, str):
            records[(candidate, path)] = record
    candidates = [name for name in order if any(key[0] == name for key in records)]
    candidates += dict.fromkeys(key[0] for key in records if key[0] not in candidates)
    sizes: dict[str, float | None] = {}
    for entry in _workload_entries(spec):
        if isinstance(path := entry.get("path"), str) and any(key[1] == path for key in records):
            sizes.setdefault(path, _number(entry.get("size_bytes")))
    for (_, path), record in records.items():
        if sizes.get(path) is None:
            sizes[path] = _number(record.get("size_bytes"))
    return records, candidates, sizes


def _delivery_mean(record: Mapping[str, Any] | None, key: str) -> float | None:
    summary = _mapping(None if record is None else record.get(key))
    return _number(summary.get("mean")) if _integer(summary.get("n")) else None


def _delivery_figure(analysis: _Analysis, order: list[str], spec: Mapping[str, Any]) -> str:
    """Where each workload file's time to delivery went, per candidate, with the exact values folded away.

    Each bar runs from the upload adapter's start to the moment the file was
    whole at the receiver (mean over trials, interval as a whisker) and splits
    at the trial's first packet and at the file's own first packet, so waiting
    behind setup and earlier files reads apart from moving the file itself.
    """
    records, candidates, sizes = _delivery_records(analysis, order, spec)
    if not records:
        return ""
    streaming = "arrivals" in _mapping(spec.get("workload"))
    measure = "from_arrival" if streaming else "from_start"
    origin_label = "file's scheduled arrival" if streaming else "upload adapter's start"
    ends = [value for record in records.values()
            for value in (_delivery_mean(record, measure),
                          _number(_mapping(record.get(measure)).get("ci_high")))
            if value is not None]
    ticks = _axis_ticks(max(ends, default=0.0))
    span = ticks[-1] or 1.0
    width = _PLOT_RIGHT - _PLOT_LEFT

    def position(seconds: float) -> float:
        return _PLOT_LEFT + width * min(max(seconds / span, 0.0), 1.0)

    used: dict[str, None] = {}
    parts: list[str] = []
    spoken: list[str] = []
    cursor = _CHART_TOP + 26
    top = cursor
    for path, size in sizes.items():
        heading = f"{path} \u00b7 {_format_size(size)}"
        parts.append(_chart_text(_LABEL_RIGHT - 80, cursor + 13, _esc(heading), "12", "ink"))
        cursor += _DELIVERY_HEADER
        for candidate in candidates:
            record = records.get((candidate, path))
            total = _delivery_mean(record, measure)
            center = cursor + _DELIVERY_STEP / 2
            cursor += _DELIVERY_STEP
            parts.append(_chart_text(_LABEL_RIGHT, center + 4, _esc(candidate), "11", "muted", "end"))
            if total is None:
                parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not recorded", "10.5", "muted",
                                         style="italic"))
                continue
            after_first = _delivery_mean(record, "from_first_packet")
            transfer = _delivery_mean(record, "transfer")
            first = total if streaming or after_first is None else min(after_first, total)
            segments = [("startup", total - first)]
            if transfer is None:
                segments.append(("unsplit", first))
            else:
                transfer = min(transfer, first)
                segments += [("waiting", first - transfer), ("transfer", transfer)]
            left = 0.0
            bar = []
            for name, seconds in segments:
                if seconds <= 0:
                    continue
                used[name] = None
                x0, x1 = position(left), position(left + seconds)
                bar.append(f'<rect x="{x0:.1f}" y="{center - _DELIVERY_BAR / 2:.1f}" '
                           f'width="{max(x1 - x0, 0.8):.1f}" height="{_DELIVERY_BAR}" '
                           f'fill="var(--{_DELIVERY_PARTS[name][0]})"/>')
                left += seconds
            interval = _mapping(record.get(measure))
            low, high = _number(interval.get("ci_low")), _number(interval.get("ci_high"))
            if (_integer(interval.get("n")) or 0) >= 2 and low is not None and high is not None and high > low:
                bar.append(
                    f'<line x1="{position(low):.1f}" y1="{center:.1f}" x2="{position(high):.1f}" '
                    f'y2="{center:.1f}" stroke="var(--ink)" stroke-width="1"/>'
                    f'<line x1="{position(high):.1f}" y1="{center - 4:.1f}" x2="{position(high):.1f}" '
                    f'y2="{center + 4:.1f}" stroke="var(--ink)" stroke-width="1"/>'
                )
            detail = (f"{candidate}, {path}: {total:,.2f} s from the {origin_label}"
                      + ("" if transfer is None else f", {transfer:,.2f} s of it moving the file"))
            spoken.append(detail)
            value = f"{total:,.1f} s" + ("" if transfer is None else f" \u00b7 moving {transfer:,.1f} s")
            parts.append(f"<g><title>{_esc(detail)}</title>{''.join(bar)}</g>")
            parts.append(_chart_text(_VALUE_LEFT, center + 4, _esc(value), "10.5", "muted"))
        cursor += 6
    bottom = cursor
    legend = _legend([_DELIVERY_PARTS[name] for name in _DELIVERY_PARTS if name in used], _CHART_TOP + 6)
    figure = _svg(
        "fig-delivery", int(bottom + _AXIS_SPACE),
        "Mean time to delivery of each workload file, split into waiting and moving the file",
        _esc("; ".join(spoken)),
        legend + _chart_axis(ticks, position, top, bottom, f"Seconds from the {origin_label}")
        + "".join(parts),
    )
    passes = max((_integer(record.get("passes")) or 1 for record in records.values()), default=1)
    unattributed = [
        candidate for candidate in candidates
        if not any(_delivery_mean(record, "transfer") is not None
                   for (name, _), record in records.items() if name == candidate)
    ]
    caption = (
        '<span class="label">Figure 1b.</span> Mean time until each workload file was whole at its '
        "final path at the receiver, over verified trials; the whisker is the "
        f"{_esc(analysis.interval_name)}. Grey is the adapter's start-up before the trial's first "
        "packet; salmon is the wait before the file's own first packet (connection setup and earlier "
        "files); dark blue is the file's own transfer."
    )
    if streaming:
        caption = (
            '<span class="label">Figure 1b.</span> Mean time from each file\'s scheduled arrival '
            "until publication at the receiver, over verified trials; production gaps are excluded. "
            f"The whisker is the {_esc(analysis.interval_name)}. Salmon is queueing after arrival "
            "before the file's first packet; dark blue is transfer."
        )
    if passes > 1:
        caption += (f" Each trial offers every file {passes} times: a bar is the mean over those "
                    "copies within each trial, then across trials, so it includes queueing behind "
                    "earlier passes.")
    if unattributed:
        verb = "carries" if len(unattributed) == 1 else "carry"
        caption += (f" Light blue: {_esc(', '.join(unattributed))} {verb} every file in one stream, so "
                    "waiting and transfer cannot be told apart.")
    return _captioned(figure, caption) + _delivery_values(records, candidates, sizes)


def _delivery_values(records: Mapping[tuple[str, str], Mapping[str, Any]], candidates: list[str],
                     sizes: Mapping[str, float | None]) -> str:
    """The exact means and intervals behind Figure 1b, folded away under it."""
    unknown = '<span class="muted">&ndash;</span>'

    def cell(record: Mapping[str, Any] | None, key: str) -> str:
        if (mean := _delivery_mean(record, key)) is None:
            return unknown
        summary = _mapping(_mapping(record).get(key))
        text = _esc(f"{mean:,.2f}")
        low, high = _number(summary.get("ci_low")), _number(summary.get("ci_high"))
        if (_integer(summary.get("n")) or 0) >= 2 and low is not None and high is not None:
            text += f'<br><span class="small">({_esc(f"{low:,.2f}")}&ndash;{_esc(f"{high:,.2f}")})</span>'
        return text

    rows = [
        [_esc(path) if index == 0 else "", _esc(_format_size(size)) if index == 0 else "", _esc(candidate),
         *(cell(records.get((candidate, path)), key) for key, _ in _DELIVERY_TIMES)]
        for path, size in sizes.items()
        for index, candidate in enumerate(candidates)
    ]
    table = _table(
        ["File", "Size", "Candidate", *(f"{label} (s)" for _, label in _DELIVERY_TIMES)],
        rows, "Mean seconds to delivery behind Figure 1b, interval in brackets. From arrival "
              "counts from each file's scheduled availability; from first packet counts from the "
              "trial's first packet; transfer from the file's own first packet.",
        align="lnknnnn", key="delivery-values",
    )
    return f'<details class="values"><summary>Exact values</summary>{table}</details>'


# Figure geometry, in the SVG user units of a 780-unit-wide plot that scales to
# the column width. Labels sit left of the plot, values right of it, so rows
# stay aligned whatever the text length.
_CHART_WIDTH = 780
_LABEL_RIGHT = 92
_PLOT_LEFT = 104
_PLOT_RIGHT = 596
_VALUE_LEFT = 608
_ROW_HEIGHT = 52
_CHART_TOP = 14
_AXIS_SPACE = 44


def _svg(key: str, height: int, title: str, description: str, body: str) -> str:
    """One accessible, static SVG chart; both text nodes are pre-escaped."""
    return (
        f'<svg class="chart" xmlns="http://www.w3.org/2000/svg" role="img" '
        f'viewBox="0 0 {_CHART_WIDTH} {height}" width="{_CHART_WIDTH}" height="{height}" '
        f'aria-labelledby="{key}-title {key}-desc">'
        f'<title id="{key}-title">{title}</title>'
        f'<desc id="{key}-desc">{description}</desc>{body}</svg>'
    )


def _chart_text(x: float, y: float, text: str, size: str, fill: str, anchor: str = "start",
                style: str = "") -> str:
    extra = f' font-style="{style}"' if style else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" fill="var(--{fill})" font-size="{size}" '
        f'text-anchor="{anchor}"{extra}>{text}</text>'
    )


def _chart_axis(ticks: list[float], position, top: float, bottom: float, label: str) -> str:
    """Gridlines at every tick, tick numbers under the plot, one axis title."""
    step = ticks[1] - ticks[0] if len(ticks) > 1 else 1.0
    parts = []
    for tick in ticks:
        x = position(tick)
        parts.append(
            f'<line x1="{x:.1f}" y1="{top:.1f}" x2="{x:.1f}" y2="{bottom:.1f}" '
            'stroke="var(--grid)" stroke-width="1"/>'
        )
        parts.append(
            _chart_text(x, bottom + 16, _esc(_tick_text(tick, step)), "11", "muted", "middle")
        )
    middle = (_PLOT_LEFT + _PLOT_RIGHT) / 2
    parts.append(_chart_text(middle, bottom + 34, label, "11.5", "muted", "middle"))
    return "".join(parts)


def _interval_marks(low: float, high: float, center: float) -> str:
    """Whisker with end caps for one confidence interval."""
    return (
        f'<line x1="{low:.1f}" y1="{center:.1f}" x2="{high:.1f}" y2="{center:.1f}" '
        'stroke="var(--mark)" stroke-width="1.3"/>'
        f'<line x1="{low:.1f}" y1="{center - 5:.1f}" x2="{low:.1f}" y2="{center + 5:.1f}" '
        'stroke="var(--mark)" stroke-width="1.3"/>'
        f'<line x1="{high:.1f}" y1="{center - 5:.1f}" x2="{high:.1f}" y2="{center + 5:.1f}" '
        'stroke="var(--mark)" stroke-width="1.3"/>'
    )


_DISTRIBUTION_ROW = 66


def _goodput_figure(analysis: _Analysis, order: list[str], incomplete: bool) -> str:
    """Per-candidate goodput distribution: every trial, quartiles, median, mean and interval."""
    observed: dict[str, list[tuple[int | None, float]]] = {}
    for candidate in analysis.candidates:
        for entry in analysis.summary(candidate, "goodput_Bps").get("observations") or []:
            if isinstance(entry, Mapping) and (value := _number(entry.get("value"))) is not None:
                observed.setdefault(candidate, []).append((_integer(entry.get("trial")), value))

    magnitudes = [value for series in observed.values() for _, value in series]
    magnitudes += [
        value for candidate in analysis.candidates
        if (value := analysis.value(candidate, "goodput_Bps", "ci_high")) is not None
    ]
    if not magnitudes:
        return (
            '<p class="empty">No verified trial recorded a throughput measurement, so there is '
            "nothing to plot.</p>"
        )

    factor, unit = _rate_unit(max(magnitudes))
    ticks = _axis_ticks(max(magnitudes) / factor)
    span = ticks[-1] or 1.0
    plot_width = _PLOT_RIGHT - _PLOT_LEFT

    def tick_position(tick: float) -> float:
        return _PLOT_LEFT + plot_width * min(max(tick / span, 0.0), 1.0)

    def position(value: float) -> float:
        return tick_position(value / factor)

    bottom = _CHART_TOP + _DISTRIBUTION_ROW * len(order)
    parts = [_chart_axis(ticks, tick_position, _CHART_TOP, bottom,
                         f"Goodput per verified trial ({_esc(unit)})")]
    spoken = []
    for index, protocol in enumerate(order):
        center = _CHART_TOP + _DISTRIBUTION_ROW * index + 22
        parts.append(_chart_text(_LABEL_RIGHT, center + 2, _esc(protocol), "12.5", "ink", "end"))
        if protocol not in analysis.candidates:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not run", "11.5", "muted",
                                     style="italic"))
            spoken.append(f"{protocol}: not run")
            continue
        trials = sorted(observed.get(protocol, []), key=lambda item: item[1])
        parts.append(_chart_text(_LABEL_RIGHT, center + 16, f"n={len(trials)}", "10.5", "muted",
                                 "end"))
        median = analysis.value(protocol, "goodput_Bps", "median")
        mean = analysis.value(protocol, "goodput_Bps")
        if median is None or mean is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "no verified trial",
                                     "11.5", "muted", style="italic"))
            spoken.append(f"{protocol}: no verified trial")
            continue
        q1 = analysis.value(protocol, "goodput_Bps", "q1")
        q3 = analysis.value(protocol, "goodput_Bps", "q3")
        if q1 is not None and q3 is not None:
            left, right = position(q1), position(q3)
            parts.append(
                f'<rect x="{left:.1f}" y="{center - 7:.1f}" width="{max(right - left, 1.0):.1f}" '
                'height="14" fill="var(--mark-soft)"/>'
            )
        middle = position(median)
        parts.append(
            f'<line x1="{middle:.1f}" y1="{center - 10:.1f}" x2="{middle:.1f}" '
            f'y2="{center + 10:.1f}" stroke="var(--ink)" stroke-width="2"/>'
        )
        outliers = set(_trial_list(analysis.summary(protocol, "goodput_Bps").get("outlier_trials")))
        for rank, (trial, value) in enumerate(trials):
            x = position(value)
            y = center + (-3 if rank % 2 else 3)
            flagged = trial in outliers
            mark = (
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.4" fill="var(--flag)" '
                'stroke="var(--paper)" stroke-width="1"/>'
                if flagged else
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="var(--paper)" '
                'stroke="var(--mark)" stroke-width="1.2"/>'
            )
            tip = (f"{protocol} trial {'?' if trial is None else trial}: "
                   f"{_scaled_rate(value, factor, unit)}{' (outlier)' if flagged else ''}")
            parts.append(
                f'<g class="trial-mark" {_trial_attributes(protocol, trial)}>'
                f"<title>{_esc(tip)}</title>"
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="transparent"/>{mark}</g>'
            )
            if flagged:
                parts.append(_chart_text(x, center - 13, f"trial {trial}", "10", "flag", "middle"))
        mean_y = center + 22
        low = analysis.value(protocol, "goodput_Bps", "ci_low")
        high = analysis.value(protocol, "goodput_Bps", "ci_high")
        if low is not None and high is not None:
            parts.append(_interval_marks(position(low), position(high), mean_y))
        parts.append(
            f'<circle cx="{position(mean):.1f}" cy="{mean_y:.1f}" r="4" fill="var(--mark)" '
            'stroke="var(--paper)" stroke-width="1.2"/>'
        )
        median_text = _scaled_rate(median, factor, unit)
        parts.append(_chart_text(_VALUE_LEFT, center + 2, _esc(f"median {median_text}"), "12",
                                 "ink"))
        interval = (
            _range_text(low, high, factor, unit)
            if analysis.count(protocol, "goodput_Bps") >= 2 else None
        )
        mean_text = f"mean {_scaled_rate(mean, factor, unit)}"
        parts.append(_chart_text(_VALUE_LEFT, center + 16, _esc(mean_text), "10.5", "muted"))
        detail = f"{analysis.ci_label} {interval}" if interval else "no interval (n < 2)"
        parts.append(_chart_text(_VALUE_LEFT, center + 29, _esc(detail), "10.5", "muted"))
        spoken_text = (
            f"{protocol}: median {median_text}, {mean_text} over "
            f'{_plural(len(trials), "verified trial")}'
        )
        if outliers:
            spoken_text += "; outlier trials " + ", ".join(str(trial) for trial in sorted(outliers))
        spoken.append(spoken_text)

    caption = (
        f'<span class="label">Figure 1a.</span> {_term("Goodput", _meaning("goodput_Bps"))} of every '
        f"verified trial. Circle = one trial (red and labelled = outside the "
        f"{_term('Tukey fences', _TUKEY_MEANING)}), shaded box = "
        f"{_term('interquartile range', _IQR_MEANING)}, bar = median; the dot below is the mean "
        f"with its {_term(_esc(analysis.interval_name), _INTERVAL_MEANING)}."
    )
    if incomplete:
        caption += " Provisional: the experiment is incomplete."
    figure = _svg(
        "fig-goodput", bottom + _AXIS_SPACE,
        "Goodput distribution per candidate with median, quartiles, mean and interval",
        _esc("; ".join(spoken)) or "no measurement recorded",
        "".join(parts),
    )
    return _captioned(figure, caption)


def _bins(values: Any, length: int) -> list[float] | None:
    """Recorded per-bin byte counts padded to ``length``, or None when the series was not recorded."""
    if not isinstance(values, list):
        return None
    counts = [max(_number(value) or 0.0, 0.0) for value in values[:length]]
    return counts + [0.0] * (length - len(counts))


def _deliveries(value: Any) -> dict[str, Any] | None:
    """Adapter start and ``(delivered_s, size_bytes, path)`` per file, by delivery time, or None."""
    if not isinstance(value, Mapping):
        return None
    files = []
    for entry in value.get("files") if isinstance(value.get("files"), list) else []:
        entry = _mapping(entry)
        if (delivered := _number(entry.get("delivered_s"))) is None:
            continue
        path = entry.get("path")
        files.append((delivered, _number(entry.get("size_bytes")), path if isinstance(path, str) else None))
    return {"offered_s": _number(value.get("offered_s")), "files": sorted(files, key=lambda item: item[0])}


def _timeline_view(document: Any) -> dict[str, Any] | None:
    """Per-bin bytes each way, the forward rate and the phase offsets of one ``timeline.json``."""
    if not isinstance(document, Mapping):
        return None
    interval = _number(document.get("interval_s"))
    raw = document.get("forward_bytes")
    if interval is None or interval <= 0 or not isinstance(raw, list) or not raw:
        return None
    forward = _bins(raw, len(raw)) or []
    series = {
        key: _bins(document.get(f"{key}_bytes"), len(forward))
        for key in ("reverse", "forward_lost", "reverse_lost", "goodput")
    }
    lost = [
        index for index in range(len(forward))
        if any(values[index] > 0 for key in ("forward_lost", "reverse_lost")
               if (values := series[key]) is not None)
    ]
    phases = _mapping(document.get("phases"))
    return {
        "interval": interval,
        "forward": forward,
        **series,
        "rates": [value / interval for value in forward],
        "duration": interval * len(forward),
        "lost_bins": lost,
        "deliveries": _deliveries(document.get("deliveries")),
        "offsets": {
            key: _number(phases.get(key))
            for key in ("first_flow_s", "bulk_start_s", "bulk_end_s", "last_flow_s",
                        "max_idle_gap_start_s")
        },
        "phases": {key: _number(phases.get(key)) for key in PHASE_FIELDS},
    }


def _timeline_trials(
    analysis: _Analysis, rows: list[Mapping[str, Any]], timelines: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Every trial with a readable timeline."""
    trials = []
    for row in rows:
        candidate, relative = row.get("candidate"), row.get("timeline")
        if not isinstance(candidate, str) or not isinstance(relative, str):
            continue
        view = _timeline_view(timelines.get(relative))
        if view is None:
            continue
        trial = _integer(row.get("trial"))
        outliers = _trial_list(analysis.summary(candidate, "goodput_Bps").get("outlier_trials"))
        trials.append({
            **view, "candidate": candidate, "trial": trial, "ok": succeeded(row),
            "outlier": trial in outliers, "goodput_Bps": _number(row.get("goodput_Bps")),
        })
    return trials


def _trial_attributes(candidate: str, trial: int | None) -> str:
    """Attributes the page script uses to pin one trial in the timeline explorer."""
    return f'data-candidate="{_esc(candidate)}" data-trial="{"" if trial is None else trial}"'


_STRIP_ROW = 18
_STRIP_GAP = 6
_STRIP_HEADER = 16


def _phase_strips(trials: list[dict[str, Any]], x_span: float) -> str:
    """One bar per trial on a shared clock: setup, bulk and tail, with lost frames ticked."""
    ticks = _axis_ticks(x_span)
    span = ticks[-1] or 1.0
    width = _PLOT_RIGHT - _PLOT_LEFT

    def position(seconds: float) -> float:
        return _PLOT_LEFT + width * min(max(seconds / span, 0.0), 1.0)

    top = _CHART_TOP + 26
    centers, groups = [], []
    cursor = top
    for index, entry in enumerate(trials):
        key = entry["candidate"]
        if not index or key != trials[index - 1]["candidate"]:
            # Each group gets a header line, so a candidate name of any length stays readable.
            cursor += _STRIP_GAP if index else 0
            groups.append((key, cursor))
            cursor += _STRIP_HEADER
        centers.append(cursor + _STRIP_ROW / 2)
        cursor += _STRIP_ROW
    bottom = cursor + 4
    delivered = [("ink", "file delivered")] if any(
        entry["deliveries"] and entry["deliveries"]["files"] for entry in trials) else []
    parts = [
        _legend([("setup", "setup"), ("mark", "bulk (middle 90% of forward bytes)"),
                 ("tail", "tail"), ("flag", "lost frame"), *delivered], _CHART_TOP + 6),
        _chart_axis(ticks, position, top, bottom, "Seconds from the first frame either end sent"),
    ]
    for candidate, start in groups:
        parts.append(_chart_text(_LABEL_RIGHT - 52, start + 13, _esc(candidate), "12.5", "ink"))
    spoken = []
    for entry, center in zip(trials, centers):
        offsets, phases = entry["offsets"], entry["phases"]
        label = f'{entry["candidate"]} trial {entry["trial"] if entry["trial"] is not None else "?"}'
        durations = [phases[key] for key in ("setup_s", "bulk_s", "tail_s")]
        detail = (
            " + ".join(f"{value:.1f}" for value in durations) + " s"
            if all(value is not None for value in durations) else "phases not recorded"
        )
        flags = [text for text, on in (("failed", not entry["ok"]), ("outlier", entry["outlier"])) if on]
        files = entry["deliveries"]["files"] if entry["deliveries"] else []
        spoken_text = (f"{label}: setup, bulk, tail {detail}" + "".join(f", {flag}" for flag in flags)
                       + (f", {_plural(len(files), 'file')} delivered" if files else ""))
        spoken.append(spoken_text)
        row = [
            f"<title>{_esc(spoken_text)}</title>",
            f'<rect class="row-hit" x="0" y="{center - _STRIP_ROW / 2:.1f}" width="{_CHART_WIDTH}" '
            f'height="{_STRIP_ROW}" fill="transparent"/>',
            _chart_text(_LABEL_RIGHT, center + 4, "?" if entry["trial"] is None else str(entry["trial"]),
                        "10.5", "muted", "end"),
        ]
        spans = (("setup", offsets["first_flow_s"], offsets["bulk_start_s"]),
                 ("mark", offsets["bulk_start_s"], offsets["bulk_end_s"]),
                 ("tail", offsets["bulk_end_s"], offsets["last_flow_s"]))
        drawn = False
        for fill, low, high in spans:
            if low is not None and high is not None:
                drawn = True
                row.append(
                    f'<rect x="{position(low):.1f}" y="{center - 5:.1f}" '
                    f'width="{max(position(high) - position(low), 1.0):.1f}" height="10" '
                    f'fill="var(--{fill})"/>'
                )
        if not drawn:
            row.append(_chart_text(_PLOT_LEFT + 4, center + 4, "no flow phases recorded", "11",
                                   "muted", style="italic"))
        for index in entry["lost_bins"]:
            x = position((index + 0.5) * entry["interval"])
            row.append(
                f'<line x1="{x:.1f}" y1="{center - 7:.1f}" x2="{x:.1f}" y2="{center + 7:.1f}" '
                'stroke="var(--flag)" stroke-width="1.4"/>'
            )
        for delivered_s, _, _ in files:
            x = position(delivered_s)
            row.append(
                f'<line x1="{x:.1f}" y1="{center - 10:.1f}" x2="{x:.1f}" y2="{center - 5:.1f}" '
                'stroke="var(--ink)" stroke-width="1"/>'
            )
        row.append(_chart_text(_VALUE_LEFT, center + 4, _esc(detail), "10.5", "muted"))
        if flags:
            row.append(_chart_text(_CHART_WIDTH - 2, center + 4, _esc(" · ".join(flags)), "10.5",
                                   "flag", "end"))
        parts.append(
            f'<g class="trial-row" {_trial_attributes(entry["candidate"], entry["trial"])}>'
            f'{"".join(row)}</g>'
        )
    return _svg(
        "fig-phases", int(bottom + _AXIS_SPACE),
        "Setup, bulk and tail phases of every trial on a shared clock",
        _esc("; ".join(spoken)), "".join(parts),
    )


def _explorer_payload(order: list[str], trials: list[dict[str, Any]]) -> dict[str, Any]:
    """What the timeline explorer draws: whole bytes per bin, phase offsets, deliveries and trial flags."""
    def whole(values: list[float] | None) -> list[int] | None:
        return None if values is None else [round(value) for value in values]

    def deliveries(value: dict[str, Any] | None) -> dict[str, Any] | None:
        return None if value is None else {
            "offered_s": value["offered_s"],
            "files": [[round(delivered, 4), None if size is None else round(size), path]
                      for delivered, size, path in value["files"]],
        }

    extra = [entry["candidate"] for entry in trials if entry["candidate"] not in order]
    return {
        "candidates": [*order, *dict.fromkeys(extra)],
        "trials": [
            {
                "candidate": entry["candidate"], "trial": entry["trial"],
                "ok": entry["ok"], "outlier": entry["outlier"], "goodput_Bps": entry["goodput_Bps"],
                "interval": entry["interval"],
                **{key: whole(entry[key]) for key in ("forward", "reverse", "forward_lost",
                                                      "reverse_lost", "goodput")},
                "offsets": entry["offsets"], "phases": entry["phases"],
                "deliveries": deliveries(entry["deliveries"]),
            }
            for entry in trials
        ],
    }


def _timeline_figures(trials: list[dict[str, Any]], order: list[str]) -> str:
    """Phase strips of every trial (Figure 2a) and the interactive explorer over the same trials (2b)."""
    rank = {name: index for index, name in enumerate(order)}
    trials = sorted(trials, key=lambda item: (
        rank.get(item["candidate"], len(order)), item["candidate"],
        item["trial"] is None, item["trial"] or 0,
    ))
    x_span = max(
        max(entry["duration"], entry["offsets"]["last_flow_s"] or 0.0) for entry in trials
    ) or 1.0
    sources = "a trial in Figure 1a or Figure 2a"
    delivered = (
        " Short dark ticks above a bar mark each file becoming whole at the receiver."
        if any(entry["deliveries"] and entry["deliveries"]["files"] for entry in trials) else ""
    )
    strips = _captioned(
        _phase_strips(trials, x_span),
        '<span class="label">Figure 2a.</span> Where each trial spent its time, on one '
        "clock from the first frame either end sent. Grey = setup before the bulk transfer, blue = "
        "bulk (the middle 90% of forward bytes), red = tail after it; red ticks mark frames sent in "
        f"either direction and then lost.{delivered} The seconds on the right are setup + bulk + "
        "tail. Click a trial to open it in Figure 2b.",
    )
    explorer = (
        '<figure class="explorer" id="timeline-explorer">'
        '<figcaption><span class="label">Figure 2b.</span> Timeline explorer. Choose '
        f"what to plot and which trials; hover a line to read it, click a line (or {sources}) to "
        "pin it with its phases, lost frames and file deliveries, drag across the plot to zoom into "
        "a time span and double-click to zoom out. Forward bytes are counted as they reached the "
        "receiver, reverse bytes as they reached the sender. Goodput counts first-time transfer "
        "payload bytes as they reached the receiver: retransmitted and duplicate bytes are left "
        "out, FTP counts its data connections only and BSR its file bytes only. A pinned trial "
        "marks each file delivery with a dot on its line; hover the pinned "
        "line to list the files delivered in that bin.</figcaption>"
        '<noscript><p class="empty">The explorer is drawn by the page\'s inline script, which is '
        "disabled; Figure 2a carries the same phases.</p></noscript></figure>"
        '<script id="timeline-data" type="application/json">'
        f"{_embed(_explorer_payload(order, trials))}</script>"
    )
    return strips + explorer


def _phase_table(analysis: _Analysis, order: list[str]) -> str:
    """Median phase durations per candidate, with the interquartile range beside each."""
    rows = []
    missing = '<span class="muted">not run</span>'
    uncaptured = '<span class="muted">not captured</span>'
    for protocol in order:
        if protocol not in analysis.candidates:
            rows.append([f'{_candidate(protocol, order)} <span class="flag">not run</span>']
                        + [missing] * len(PHASE_FIELDS))
            continue
        cells = []
        for metric in PHASE_FIELDS:
            median = analysis.value(protocol, metric, "median")
            if median is None:
                cells.append(uncaptured)
                continue
            cell = f"{median:,.2f}"
            q1, q3 = analysis.value(protocol, metric, "q1"), analysis.value(protocol, metric, "q3")
            if analysis.count(protocol, metric) >= 2 and q1 is not None and q3 is not None:
                cell += f' <span class="muted">({q1:,.2f}&ndash;{q3:,.2f})</span>'
            cells.append(cell)
        rows.append([_candidate(protocol, order), *cells])
    caption = (
        '<span class="label">Table 2.</span> Median seconds per phase over verified trials, '
        "interquartile range in brackets. Phases come from the sender/receiver flow in each "
        "trial's capture and are defined in Appendix E."
    )
    phases = [metric_definition(key) for key in PHASE_FIELDS]
    return _table(
        ["Candidate", *(f"{phase.label} ({phase.unit})" for phase in phases)],
        rows, caption, align="lnnnn", key="table-2",
    )


def _timeline_section(
    analysis: _Analysis, order: list[str], rows: list[Mapping[str, Any]],
    timelines: Mapping[str, Any],
) -> str:
    """Phase strips of every trial, the interactive timeline explorer, then the phase medians."""
    trials = _timeline_trials(analysis, rows, timelines)
    table = _phase_table(analysis, order)
    if not trials:
        return (
            '<p class="empty">No trial recorded a capture timeline, so there are no per-trial '
            "timelines to draw.</p>" + table
        )
    return _timeline_figures(trials, order) + table


def _difference_figure(analysis: _Analysis) -> str:
    """Matched differences as a forest plot around a no-difference line."""
    comparisons = analysis.goodput_comparisons
    magnitudes = [
        abs(value) for entry in comparisons
        for key in ("mean_delta", "ci_low", "ci_high")
        if (value := _number(entry.get(key))) is not None
    ]
    if not magnitudes:
        return (
            '<p class="empty">No repetition produced a matched pair, so there is no difference '
            "to plot.</p>"
        )
    factor, unit = _rate_unit(max(magnitudes))
    ticks = _axis_ticks(max(magnitudes) / factor, target=3)
    span = ticks[-1] or 1.0
    half = (_PLOT_RIGHT - _PLOT_LEFT) / 2
    middle = _PLOT_LEFT + half

    def position(value: float) -> float:
        return middle + half * min(max(value / span, -1.0), 1.0)

    bottom = _CHART_TOP + _ROW_HEIGHT * len(comparisons)
    signed = [-tick for tick in reversed(ticks[1:])] + ticks
    parts = [
        _chart_axis(signed, position, _CHART_TOP, bottom,
                    f"Matched difference, b minus a ({_esc(unit)})"),
        f'<line x1="{middle:.1f}" y1="{_CHART_TOP:.1f}" x2="{middle:.1f}" y2="{bottom:.1f}" '
        'stroke="var(--muted)" stroke-width="1.2"/>',
    ]
    spoken = []
    for index, entry in enumerate(comparisons):
        center = _CHART_TOP + _ROW_HEIGHT * index + 24
        pair = f'{entry["candidate_b"]} \u2212 {entry["candidate_a"]}'
        parts.append(_chart_text(_LABEL_RIGHT, center + 2, _esc(pair), "12.5", "ink", "end"))
        difference = _number(entry.get("mean_delta"))
        if difference is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "no comparable pair", "11.5",
                                     "muted", style="italic"))
            spoken.append(f"{pair}: no comparable pair")
            continue
        pairs = _integer(entry.get("n")) or 0
        parts.append(_chart_text(_LABEL_RIGHT, center + 16, f"n={pairs}", "10.5", "muted", "end"))
        low, high = _number(entry.get("ci_low")), _number(entry.get("ci_high"))
        if low is not None and high is not None:
            parts.append(_interval_marks(position(low / factor), position(high / factor), center))
        point = position(difference / factor)
        parts.append(
            f'<circle cx="{point:.1f}" cy="{center:.1f}" r="4.2" fill="var(--mark)" '
            'stroke="var(--paper)" stroke-width="1.2"/>'
        )
        value_text = _scaled_rate(difference, factor, unit, signed=True)
        parts.append(_chart_text(_VALUE_LEFT, center + 2, _esc(value_text), "12", "ink"))
        interval = _range_text(low, high, factor, unit, signed=True) if pairs >= 2 else None
        detail = f"{analysis.ci_label} {interval}" if interval else "no interval (n < 2)"
        parts.append(_chart_text(_VALUE_LEFT, center + 16, _esc(detail), "10.5", "muted"))
        spoken.append(f'{pair}: {value_text} over {_plural(pairs, "matched pair")}')

    return _svg(
        "fig-difference", bottom + _AXIS_SPACE,
        f"Mean matched difference per candidate pair with {_esc(analysis.interval_name)}s",
        _esc("; ".join(spoken)) or "no matched pair recorded",
        "".join(parts),
    )


def _overhead_stats(analysis: _Analysis, spec: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Per-candidate wire cost, read from the shared derived-metric summaries.

    Overhead is what the link carried beyond the delivered payload: forward
    overhead is captured forward bytes minus delivered bytes (framing,
    protocol headers, control exchanges and retransmitted payload), and every
    reverse byte is overhead because no payload travels back. Each value is
    the mean of the per-trial values over the verified trials that recorded
    them; a trial missing a capture is counted as uncaptured rather than
    assumed to be zero.
    """
    capacity = _number(_mapping(_mapping(spec.get("network")).get("reverse")).get("rate_Bps"))
    stats: dict[str, dict[str, Any]] = {}
    for candidate, record in analysis.candidates.items():
        captured = analysis.count(candidate, "total_wire_bytes")

        def mean(metric: str) -> float | None:
            return analysis.value(candidate, metric) if captured else None

        reverse_rate = mean("reverse_rate_Bps")
        stats[candidate] = {
            "captured": captured,
            "verified": _integer(record.get("trials_ok")) or 0,
            "delivered": mean("delivered_bytes"),
            "forward_overhead": mean("forward_overhead_bytes"),
            "forward_lost": mean("forward_lost_bytes"),
            "forward_duplicate": mean("forward_duplicate_bytes"),
            "reverse": mean("reverse_wire_bytes"),
            "overhead_ratio": mean("overhead_ratio"),
            "reverse_share": mean("reverse_overhead_share"),
            "reverse_rate": reverse_rate,
            "reverse_capacity": capacity,
            "reverse_utilisation": (
                reverse_rate / capacity
                if reverse_rate is not None and capacity is not None and capacity > 0
                else None
            ),
        }
    return stats


def _legend(items: list[tuple[str, str]], y: float) -> str:
    """Swatch plus label for each stacked segment, drawn above the plot."""
    parts = []
    x = _PLOT_LEFT
    for fill, label in items:
        parts.append(
            f'<rect x="{x:.1f}" y="{y - 8:.1f}" width="10" height="10" fill="var(--{fill})"/>'
        )
        parts.append(_chart_text(x + 15, y + 1, _esc(label), "11", "muted"))
        x += 22 + 6.2 * len(label)
    return "".join(parts)


_FORWARD_PARTS = {
    "flag": "lost in transit", "tail": "duplicate payload received",
    "setup": "headers, framing and control", "mark-soft": "forward overhead",
}


def _forward_parts(entry: Mapping[str, Any]) -> list[tuple[str, float]]:
    """Forward overhead as (fill, bytes) segments: lost, duplicate and the clamped remainder.

    With neither lost nor duplicate bytes recorded it stays one undivided segment; a
    component that was not recorded stays inside the remainder.
    """
    forward = max(entry["forward_overhead"], 0.0)
    known = [
        (fill, max(value, 0.0))
        for fill, value in (("flag", entry["forward_lost"]), ("tail", entry["forward_duplicate"]))
        if value is not None
    ]
    if not known:
        return [("mark-soft", forward)]
    return [*known, ("setup", max(entry["forward_overhead"] - sum(value for _, value in known), 0.0))]


def _overhead_split(stats: dict[str, dict[str, Any]]) -> bool:
    """Whether any candidate recorded lost or duplicate forward bytes to split overhead by."""
    return any(
        entry["forward_lost"] is not None or entry["forward_duplicate"] is not None
        for entry in stats.values()
    )


def _overhead_figure(stats: dict[str, dict[str, Any]], order: list[str]) -> str:
    """Wasted wire bytes per trial: forward overhead by cause, then reverse bytes."""
    captured = [
        entry for entry in stats.values()
        if entry["forward_overhead"] is not None and entry["reverse"] is not None
    ]
    totals = [
        sum(value for _, value in _forward_parts(entry)) + entry["reverse"] for entry in captured
    ]
    if not totals:
        return (
            '<p class="empty">No successful trial captured both directions, so there is no '
            "overhead to plot.</p>"
        )
    factor, unit = _size_unit(max(totals))
    ticks = _axis_ticks(max(totals) / factor)
    span = ticks[-1] or 1.0
    width = _PLOT_RIGHT - _PLOT_LEFT
    legend_space = 26

    def position(value: float) -> float:
        return _PLOT_LEFT + width * min(max(value / span, 0.0), 1.0)

    top = _CHART_TOP + legend_space
    bottom = top + _ROW_HEIGHT * len(order)
    fills = {fill for entry in captured for fill, _ in _forward_parts(entry)}
    parts = [
        _legend([*((fill, label) for fill, label in _FORWARD_PARTS.items() if fill in fills),
                 ("mark", "reverse bytes")], _CHART_TOP + 6),
        _chart_axis(ticks, position, top, bottom, f"Overhead per trial ({_esc(unit)})"),
    ]
    spoken = []
    for index, protocol in enumerate(order):
        center = top + _ROW_HEIGHT * index + 22
        parts.append(_chart_text(_LABEL_RIGHT, center + 2, _esc(protocol), "12.5", "ink", "end"))
        entry = stats.get(protocol)
        if entry is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not run", "11.5", "muted",
                                     style="italic"))
            spoken.append(f"{protocol}: not run")
            continue
        forward, reverse = entry["forward_overhead"], entry["reverse"]
        if forward is None or reverse is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not captured", "11.5",
                                     "muted", style="italic"))
            spoken.append(f"{protocol}: not captured")
            continue
        parts.append(_chart_text(_LABEL_RIGHT, center + 16, f'n={entry["captured"]}', "10.5",
                                 "muted", "end"))
        if forward + reverse <= 0:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4,
                                     "capture below delivered payload", "11.5", "flag",
                                     style="italic"))
        else:
            cursor = float(_PLOT_LEFT)
            segments = _forward_parts(entry)
            drawn = 0.0
            for fill, value in segments:
                drawn += value
                boundary = position(drawn / factor)
                if boundary - cursor > 0:
                    parts.append(
                        f'<rect x="{cursor:.1f}" y="{center - 8:.1f}" '
                        f'width="{boundary - cursor:.1f}" height="16" fill="var(--{fill})"/>'
                    )
                cursor = boundary
            end = position((drawn + reverse) / factor)
            parts.append(
                f'<rect x="{cursor:.1f}" y="{center - 8:.1f}" '
                f'width="{max(end - cursor, 1.0):.1f}" height="16" fill="var(--mark)"/>'
            )
        total_text = f"{_scaled_number(forward + reverse, factor, decimals=1)} {unit}"
        parts.append(_chart_text(_VALUE_LEFT, center + 2, _esc(total_text), "12", "ink"))
        split = (
            f"forward {_scaled_number(forward, factor, decimals=1)}, "
            f"reverse {_scaled_number(reverse, factor, decimals=1)}"
        )
        parts.append(_chart_text(_VALUE_LEFT, center + 16, _esc(split), "10.5", "muted"))
        causes = "".join(
            f", {_FORWARD_PARTS[fill]} {_scaled_number(value, factor, decimals=1)}"
            for fill, value in _forward_parts(entry) if fill != "mark-soft"
        )
        spoken.append(f"{protocol}: {total_text} overhead, {split}{causes} {unit}")

    return _svg(
        "fig-overhead", bottom + _AXIS_SPACE,
        "Wire overhead per trial split into forward and reverse bytes",
        _esc("; ".join(spoken)) or "no capture recorded",
        "".join(parts),
    )


def _reverse_figure(stats: dict[str, dict[str, Any]], order: list[str]) -> str:
    """Reverse-direction wire rate, against the configured reverse capacity when known."""
    utilisations = [
        entry["reverse_utilisation"] for entry in stats.values()
        if entry["reverse_utilisation"] is not None
    ]
    rates = [
        entry["reverse_rate"] for entry in stats.values() if entry["reverse_rate"] is not None
    ]
    if not rates:
        return (
            '<p class="empty">No successful trial captured the reverse direction over a recorded '
            "elapsed time, so there is no reverse rate to plot.</p>"
        )
    share = len(utilisations) == len(rates)
    if share:
        factor, unit = 0.01, "% of the configured reverse rate"
        ticks = _axis_ticks(max(max(utilisations) * 100, 1.0))
    else:
        factor, unit = _rate_unit(max(rates))
        unit = f"{unit} on the reverse link"
        ticks = _axis_ticks(max(rates) / factor)
    span = ticks[-1] or 1.0
    width = _PLOT_RIGHT - _PLOT_LEFT

    def position(value: float) -> float:
        return _PLOT_LEFT + width * min(max(value / span, 0.0), 1.0)

    bottom = _CHART_TOP + _ROW_HEIGHT * len(order)
    parts = [_chart_axis(ticks, position, _CHART_TOP, bottom, f"Reverse wire rate ({unit})")]
    spoken = []
    for index, protocol in enumerate(order):
        center = _CHART_TOP + _ROW_HEIGHT * index + 22
        parts.append(_chart_text(_LABEL_RIGHT, center + 2, _esc(protocol), "12.5", "ink", "end"))
        entry = stats.get(protocol)
        rate = None if entry is None else entry["reverse_rate"]
        if entry is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not run", "11.5", "muted",
                                     style="italic"))
            spoken.append(f"{protocol}: not run")
            continue
        if rate is None:
            parts.append(_chart_text(_PLOT_LEFT + 4, center + 4, "not captured", "11.5",
                                     "muted", style="italic"))
            spoken.append(f"{protocol}: not captured")
            continue
        parts.append(_chart_text(_LABEL_RIGHT, center + 16, f'n={entry["captured"]}', "10.5",
                                 "muted", "end"))
        plotted = entry["reverse_utilisation"] * 100 if share else rate / factor
        end = position(plotted)
        parts.append(
            f'<rect x="{_PLOT_LEFT}" y="{center - 8:.1f}" '
            f'width="{max(end - _PLOT_LEFT, 1.0):.1f}" height="16" fill="var(--mark)"/>'
        )
        rate_factor, rate_unit = _rate_unit(rate)
        rate_text = _scaled_rate(rate, rate_factor, rate_unit)
        headline = f"{plotted:,.1f}%" if share else rate_text
        parts.append(_chart_text(_VALUE_LEFT, center + 2, _esc(headline), "12", "ink"))
        detail = rate_text if share else "of an unrecorded capacity"
        parts.append(_chart_text(_VALUE_LEFT, center + 16, _esc(detail), "10.5", "muted"))
        spoken.append(f"{protocol}: {headline} reverse wire rate ({rate_text})")

    return _svg(
        "fig-reverse", bottom + _AXIS_SPACE,
        "Reverse-direction wire rate per candidate",
        _esc("; ".join(spoken)) or "no capture recorded",
        "".join(parts),
    )


def _overhead_table(stats: dict[str, dict[str, Any]], order: list[str]) -> str:
    """Delivered payload against the bytes each direction spent carrying it."""
    payloads = [
        entry["delivered"] for entry in stats.values() if entry["delivered"] is not None
    ]
    wasted = [
        value for entry in stats.values()
        for value in (entry["forward_overhead"], entry["reverse"])
        if value is not None
    ]
    rates = [
        entry["reverse_rate"] for entry in stats.values() if entry["reverse_rate"] is not None
    ]
    payload_factor, payload_unit = _size_unit(max(payloads)) if payloads else (1.0, "bytes")
    waste_factor, waste_unit = _size_unit(max(wasted)) if wasted else (1.0, "bytes")
    rate_factor, rate_unit = _rate_unit(max(rates)) if rates else (1.0, "B/s")
    split = _overhead_split(stats)
    columns = 10 if split else 7
    missing = '<span class="muted">not run</span>'
    uncaptured = '<span class="muted">not captured</span>'
    unknown = '<span class="muted">&ndash;</span>'
    rows = []
    for protocol in order:
        entry = stats.get(protocol)
        if entry is None:
            rows.append([f'{_candidate(protocol, order)} <span class="flag">not run</span>']
                        + [missing] * columns)
            continue
        name = _candidate(protocol, order)
        if entry["captured"] < entry["verified"]:
            name += (
                f' <span class="flag">{entry["captured"]} of {entry["verified"]} '
                "successful trials captured</span>"
            )
        if entry["delivered"] is None:
            rows.append([name] + [uncaptured] * columns)
            continue
        forward, reverse, rate = (
            entry["forward_overhead"], entry["reverse"], entry["reverse_rate"]
        )
        forward_cell = _esc(_scaled_number(forward, waste_factor, decimals=1))
        if forward < 0:
            forward_cell = f'<span class="flag">{forward_cell}</span>'
        share, utilisation = entry["reverse_share"], entry["reverse_utilisation"]
        causes = dict(_forward_parts(entry)) if forward is not None else {}
        rows.append([
            name,
            _esc(_scaled_number(entry["delivered"], payload_factor, decimals=2)),
            forward_cell,
            *(
                _esc(_scaled_number(causes[fill], waste_factor, decimals=1)) if fill in causes
                else unknown
                for fill in (("flag", "tail", "setup") if split else ())
            ),
            _esc(_scaled_number(reverse, waste_factor, decimals=1)),
            _esc(f'{entry["overhead_ratio"] * 100:,.1f}') if entry["overhead_ratio"] is not None
            else unknown,
            _esc(f"{share * 100:,.1f}") if share is not None else unknown,
            _esc(_scaled_number(rate, rate_factor, decimals=1)) if rate is not None
            else uncaptured,
            _esc(f"{utilisation * 100:,.1f}") if utilisation is not None else unknown,
        ])
    headers = [
        "Candidate", f"Delivered ({payload_unit})", f"Forward overhead ({waste_unit})",
        *((f"Lost in transit ({waste_unit})", f"Duplicate payload ({waste_unit})",
           f"Headers, framing and control ({waste_unit})") if split else ()),
        f"Reverse bytes ({waste_unit})", _term("Overhead", _meaning("overhead_ratio")) + " (%)",
        "Reverse share of overhead (%)", f"Reverse rate ({rate_unit})",
        _term("Reverse link used", "Share of the configured receiver-to-sender capacity spent on "
              "acknowledgements and replies.") + " (%)",
    ]
    caption = (
        '<span class="label">Table 4.</span> Mean wire cost per trial. Overhead is the '
        "percentage the link carried beyond the delivered payload; reverse bytes are overhead in "
        "full, and reverse link used is their rate as a share of the configured reverse "
        "capacity. Definitions and capture points are in Appendix E."
        + (" Forward overhead splits into estimated lost bytes, payload received a second time, "
           "and the remainder (headers, framing and control), clamped at zero."
           if split else "")
    )
    return _table(headers, rows, caption, align="l" + "n" * columns, key="table-4")


def _captioned(plot: str, caption: str) -> str:
    """A plot with its caption above it, or the plot's own reason for being absent."""
    if not plot.startswith("<svg"):
        return plot
    return (
        f'<figure><figcaption>{caption}</figcaption>'
        f'<div class="figure-scroll">{plot}</div></figure>'
    )


def _overhead_section(analysis: _Analysis, spec: Mapping[str, Any], order: list[str]) -> str:
    """Where the wire bytes went: forward overhead, reverse overhead, reverse link use."""
    stats = _overhead_stats(analysis, spec)
    split = _overhead_split(stats)
    forward = (
        "Forward overhead splits into estimated frame loss (red), payload the receiver got a "
        "second time (salmon) and the rest - headers, framing and control exchanges (grey); a "
        "part a trial did not record stays in the grey rest"
        if split else
        "Light = forward overhead (framing, headers, control exchanges and retransmitted payload)"
    )
    overhead = _captioned(
        _overhead_figure(stats, order),
        '<span class="label">Figure 4.</span> Mean bytes per trial that carried no delivered '
        f"payload, split by direction. {forward}; dark = reverse bytes, which are overhead in "
        "full because no payload travels back.",
    )
    reverse = _captioned(
        _reverse_figure(stats, order),
        '<span class="label">Figure 5.</span> Mean reverse-direction wire rate against the '
        "configured reverse capacity: the share of the return link each candidate spends on "
        "feedback while delivering the same payload.",
    )
    return overhead + reverse + _overhead_table(stats, order) + _loss_table(analysis, order)


def _loss_table(analysis: _Analysis, order: list[str]) -> str:
    """Frames each side sent and the share the link lost, per direction."""
    if not any(analysis.count(candidate, "forward_frames") for candidate in order):
        return ('<p class="empty">No trial recorded frames sent and lost per direction; every '
                "capture was missing.</p>")
    unknown = '<span class="muted">&ndash;</span>'

    def frames(candidate: str, metric: str) -> str:
        value = analysis.value(candidate, metric)
        return unknown if value is None else _esc(f"{value:,.0f}")

    def share(candidate: str, metric: str) -> str:
        value = analysis.value(candidate, metric)
        return unknown if value is None else _esc(f"{value * 100:,.2f}")

    rows = [
        [_candidate(candidate, order),
         frames(candidate, "forward_frames"), frames(candidate, "forward_lost_frames"),
         share(candidate, "forward_loss_ratio"),
         frames(candidate, "reverse_frames"), frames(candidate, "reverse_lost_frames"),
         share(candidate, "reverse_loss_ratio")]
        for candidate in order if candidate in analysis.candidates
    ]
    caption = (
        '<span class="label">Table 5.</span> Mean frames sent per trial and estimated loss. '
        "Sent frames are captured before the emulated link. Loss counts sent frames missing from "
        "the far capture after drain; a capture can miss a delivered frame. Netem's own drop counters "
        "provide an independent check. Compare the estimates with the configured loss in Table 6."
    )
    return _table(
        ["Candidate", "Forward sent", "Forward lost", "Forward lost (%)",
         "Reverse sent", "Reverse lost", "Reverse lost (%)"],
        rows, caption, align="lnnnnnn", key="table-5",
    )


def _ratio_text(forward: float | None, reverse: float | None) -> str:
    """Forward-to-reverse ratio of one configured setting, when both are recorded."""
    if forward is None or reverse is None:
        return '<span class="muted">&ndash;</span>'
    if reverse == 0:
        return '<span class="muted">n/a</span>' if forward else "1.0&times;"
    return f"{forward / reverse:,.1f}&times;"


def _link_table(spec: Mapping[str, Any]) -> str:
    """Configured shaping per direction, so the asymmetry is visible rather than implied."""
    network = _mapping(spec.get("network"))
    forward = _mapping(network.get("forward"))
    reverse = _mapping(network.get("reverse"))
    settings = (
        ("Rate", "rate_Bps", lambda value: _esc(_format_link_rate(_number(value)))),
        ("One-way latency", "latency_ms", lambda value: _esc(_quantity(value, "ms"))),
        ("Packet loss", "loss_percent",
         lambda value: _esc(_quantity(value, "%", tight=True))),
        ("Queue limit", "queue_packets", lambda value: _esc(_quantity(value, "packets"))),
    )
    rows = [
        [
            label,
            render(forward.get(key)),
            render(reverse.get(key)),
            _ratio_text(_number(forward.get(key)), _number(reverse.get(key))),
        ]
        for label, key, render in settings
    ]
    caption = (
        '<span class="label">Table 6.</span> Configured link shaping, applied to both '
        "directions for every candidate."
    )
    return _table(
        ["Setting", "Forward (sender \u2192 receiver)", "Reverse (receiver \u2192 sender)",
         "Forward / reverse"],
        rows, caption, align="lnnn", key="table-6",
    )


def _workload_entries(spec: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Declared workload files of the spec, in recorded order."""
    files = _mapping(spec.get("workload")).get("files")
    return [_mapping(entry) for entry in files] if isinstance(files, list) else []


def _offered(spec: Mapping[str, Any]) -> tuple[list[float], int, float | None]:
    """Every declared file size, the pass count, and the bytes offered per trial."""
    sizes = [
        size for entry in _workload_entries(spec)
        if (size := _number(entry.get("size_bytes"))) is not None
    ]
    passes = _integer(_mapping(spec.get("workload")).get("passes")) or 1
    return sizes, passes, math.fsum(sizes) * passes if sizes else None


def _conditions_band(spec: Mapping[str, Any]) -> str:
    """Header summary of the configured link each way, round trip, asymmetry and workload."""
    network = _mapping(spec.get("network"))
    forward, reverse = _mapping(network.get("forward")), _mapping(network.get("reverse"))
    if not forward and not reverse:
        return ""

    def link(direction: Mapping[str, Any]) -> str:
        rate, latency, loss, queue = (
            _number(direction.get(key))
            for key in ("rate_Bps", "latency_ms", "loss_percent", "queue_packets")
        )
        pieces = [
            None if rate is None else _format_rate(rate),
            None if latency is None else f'{_quantity(latency, "ms")} one-way',
            None if loss is None else f'{_quantity(loss, "%", tight=True)} loss',
            None if queue is None else f'queue {_quantity(queue, "packets")}',
        ]
        return _esc(" \u00b7 ".join(piece for piece in pieces if piece) or None)

    items = [
        ('Forward<span class="hint">sender &rarr; receiver</span>', link(forward)),
        ('Reverse<span class="hint">receiver &rarr; sender</span>', link(reverse)),
    ]
    latencies = [_number(side.get("latency_ms")) for side in (forward, reverse)]
    rates = [_number(side.get("rate_Bps")) for side in (forward, reverse)]
    derived = []
    if None not in latencies:
        derived.append(f'{_quantity(sum(latencies), "ms")} round trip')
    if None not in rates and rates[1] > 0:
        derived.append("symmetric rates" if rates[0] == rates[1]
                       else f"forward rate {rates[0] / rates[1]:,.1f}\u00d7 reverse")
    if derived:
        items.append(("Path", _esc(" \u00b7 ".join(derived))))
    if entries := _workload_entries(spec):
        _, passes, total = _offered(spec)
        workload = _plural(len(entries), "file") + (f" \u00d7 {passes} passes" if passes > 1 else "")
        if total is not None:
            workload += f" \u00b7 {_format_size(total)} offered per trial"
        items.append(("Workload", _esc(workload)))
    if arrivals := _mapping(_mapping(spec.get("workload")).get("arrivals")):
        interval = _format_seconds(_number(arrivals.get("interval_s")))
        deviation = _number(arrivals.get("stddev_s")) or 0
        scaling = "Size-scaled " if arrivals.get("size_scaled") else ""
        items.append(("File arrivals", _esc(
            f"{scaling}normal gaps: mean {interval}, stddev {_format_seconds(deviation)} (clamped at zero)"
            if deviation else f"{scaling}fixed gaps: {interval}")))
    cells = "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in items)
    return f'<dl class="band" aria-label="Configured conditions">{cells}</dl>'


def _conditions(spec: Mapping[str, Any]) -> str:
    """The configured conditions every candidate was observed under."""
    entries = _workload_entries(spec)
    sizes, passes, total = _offered(spec)
    files = _plural(len(entries), "file")
    if passes > 1:
        files += f" \u00d7 {passes} passes in one session"
    facts = [
        ("Workload", files),
        ("Offered bytes per trial", _exact_bytes(total)),
        ("Largest file", _exact_bytes(max(sizes)) if sizes else _esc(None)),
        ("Experiment seed", _esc(_integer(spec.get("seed")))),
        ("Trial timeout", _format_seconds(_number(spec.get("timeout_s")))),
    ]
    if arrivals := _mapping(_mapping(spec.get("workload")).get("arrivals")):
        facts.append(("File arrivals", _esc(
            f"Interval {_format_seconds(_number(arrivals.get('interval_s')))}, "
            f"stddev {_format_seconds(_number(arrivals.get('stddev_s')) or 0)}; "
            f"{'scaled by previous file size; ' if arrivals.get('size_scaled') else ''}"
            f"arrival seed {arrivals.get('seed', spec.get('seed'))}, independent of receiver completion")))
    items = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in facts)
    return (
        f"{_link_table(spec)}<h3>Workload and run settings</h3>"
        f'<dl class="facts">{items}</dl>'
    )


def _workload_table(spec: Mapping[str, Any]) -> str:
    workload = _mapping(spec.get("workload"))
    entries = workload.get("files") if isinstance(workload.get("files"), list) else []
    if not entries:
        return '<p class="muted">The resolved spec records no workload files.</p>'
    passes = _integer(workload.get("passes")) or 1
    has_hashes = any(
        isinstance(_mapping(entry).get("sha256"), str) for entry in entries
    )
    headers = ["Relative path", "Size", "SHA-256"] if has_hashes else ["Relative path", "Size"]
    rows = []
    for entry in entries:
        entry = _mapping(entry)
        size = _number(entry.get("size_bytes"))
        row = [_esc(entry.get("path")), _exact_bytes(size)]
        if has_hashes:
            digest = entry.get("sha256")
            row.append(_escaped_text(digest) if isinstance(digest, str) else '<span class="muted">not recorded</span>')
        rows.append(row)
    table = _table(headers, rows)
    if passes > 1:
        return (f'<p class="note">Each trial offers this set {passes} times, pass N under '
                f'<code>pass-N/</code>; the run directory\'s workload.json lists every generated file.</p>{table}')
    return table


def _protocol_order(spec: Mapping[str, Any], analysis: _Analysis) -> list[str]:
    """Configured candidates in configured order, then any candidate only found in rows."""
    known = set(analysis.candidates)
    order = _declared_candidates(spec)
    for protocol in sorted(known):
        if protocol not in order:
            order.append(protocol)
    return order


def _declared_candidates(spec: Mapping[str, Any]) -> list[str]:
    """Candidate names as configured, in configured order."""
    declared = spec.get("candidates")
    if not isinstance(declared, list):
        return []
    result = []
    for item in declared:
        if isinstance(item, Mapping):
            name = item.get("name")
            if isinstance(name, str) and name:
                result.append(name)
    return result


def _completeness(spec: Mapping[str, Any], rows: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Configured candidate/repetition counts against the rows actually recorded."""
    candidates = _declared_candidates(spec)
    repetitions = _integer(spec.get("repetitions"))
    planned = len(candidates) * repetitions if candidates and repetitions is not None else None
    recorded = len(rows)
    return {
        "candidates": candidates,
        "repetitions": repetitions,
        "planned": planned,
        "recorded": recorded,
        "incomplete": planned is not None and recorded < planned,
    }


def _paired_section(analysis: _Analysis) -> str:
    comparisons = analysis.goodput_comparisons
    if not comparisons:
        return (
            '<p class="empty">Fewer than two candidates were recorded, so no paired '
            "differences exist.</p>"
        )
    figure = _captioned(
        _difference_figure(analysis),
        '<span class="label">Figure 3.</span> Mean matched difference, b minus a: a dot right '
        f"of the rule means b delivered more. Whisker = {_esc(analysis.interval_name)} "
        "(bootstrap); covering the rule is not a significance test.",
    )
    rows_html = []
    for entry in comparisons:
        pair = f'{_esc(entry["candidate_b"])} \u2212 {_esc(entry["candidate_a"])}'
        used = _integer(entry.get("n")) or 0
        total = _integer(entry.get("total_pairs")) or 0
        mean_delta = _number(entry.get("mean_delta"))
        if mean_delta is None:
            difference = '<span class="muted">no comparable pair</span>'
            interval = '<span class="muted">&ndash;</span>'
        else:
            difference = _esc(_signed_rate(mean_delta))
            if used < 2:
                interval = '<span class="muted">n &lt; 2</span>'
            else:
                interval = _esc(
                    _range_text(_number(entry.get("ci_low")), _number(entry.get("ci_high")),
                                signed=True)
                    or "not computed"
                )
        reasons = []
        unmeasured = _integer(entry.get("excluded_unmeasured")) or 0
        mismatched = _integer(entry.get("excluded_seed_mismatch")) or 0
        unshared = (_integer(entry.get("only_a")) or 0) + (_integer(entry.get("only_b")) or 0)
        if unmeasured:
            reasons.append(f"{unmeasured} unverified")
        if mismatched:
            reasons.append(f"{mismatched} seed mismatch")
        if unshared:
            reasons.append(f"{unshared} unshared")
        if reasons:
            listed = ", ".join(str(value) for value in _trial_list(entry.get("excluded_trials")))
            excluded = f'<span class="flag">{_esc("; ".join(reasons))}</span>'
            if listed:
                excluded += f'<br><span class="muted small">trials {_esc(listed)}</span>'
        else:
            excluded = '<span class="muted">none</span>'
        seeds = ", ".join(str(value) for value in _trial_list(entry.get("seeds")))
        rows_html.append([
            pair, f"{used} / {total}", difference, interval, excluded,
            _esc(seeds) if seeds else '<span class="muted">none</span>',
        ])
    table_caption = (
        '<span class="label">Table 3.</span> Pairs share a trial label; a pair whose recorded '
        "trial seeds differ is excluded, as is a pair where either side has no verified "
        "measurement. Exclusions are counted under Excluded (Appendix E)."
    )
    table = _table(
        ["Pair (b \u2212 a)", "Pairs used", "Mean difference", _esc(analysis.ci_label),
         "Excluded", "Seeds"],
        rows_html, table_caption, align="knnnlk", key="table-3",
    )
    return figure + table


def _trials_section(rows: list[Mapping[str, Any]], order: list[str]) -> str:
    if not rows:
        return '<p class="empty">No trials were recorded.</p>'
    views = [_trial_view(row) for row in rows]
    table_rows = []
    for index, view in enumerate(views, 1):
        phase = rows[index - 1].get("failure_phase")
        status = (
            '<span class="good">verified</span>' if view["success"]
            else f'<span class="bad">failed ({_esc(phase)})</span>' if isinstance(phase, str) and phase
            else '<span class="bad">failed</span>'
        )
        table_rows.append([
            str(index), _candidate(view["candidate"], order), _esc(view["trial"]), status,
            _esc(_format_seconds(view["elapsed"])), _esc(_format_rate(view["goodput"])),
            view["capture_html"], view["error_html"],
        ])
    failed = sum(not view["success"] for view in views)
    caption = (
        f'<span class="label">Table A1.</span> {_plural(len(views), "recorded trial")} in '
        f'execution order; {_plural(failed, "failed trial")} excluded from every mean above.'
    )
    table = _table(
        ["Run", "Candidate", "Trial", "Result", "Time", "Goodput", "Capture", "Error"],
        table_rows, caption, align="nknknnll", key="table-a1",
    )
    raw = html.escape(json.dumps(rows, indent=2, sort_keys=True), quote=True)
    return table + f"<details><summary>Complete trial records (JSON)</summary><pre>{raw}</pre></details>"


def _provenance(manifest: Mapping[str, Any]) -> str:
    if not manifest:
        return '<p class="muted">No manifest was recorded for this run.</p>'
    rows = []
    for key in sorted(manifest):
        value = manifest[key]
        if isinstance(value, Mapping) or isinstance(value, (list, tuple)):
            try:
                rendered = json.dumps(value, sort_keys=True, default=str)
            except (TypeError, ValueError):
                rendered = "unserializable"
            rows.append([_esc(key), _escaped_text(rendered, 600)])
        else:
            rows.append([_esc(key), _esc(value)])
    table = _table(["Manifest field", "Value"], rows)
    try:
        raw = json.dumps(manifest, indent=2, sort_keys=True, default=str)
    except (TypeError, ValueError):
        raw = "manifest could not be serialized"
    return table + f"<h3>Raw manifest JSON</h3><pre>{html.escape(raw, quote=True)}</pre>"


def _provenance_hint(manifest: Mapping[str, Any]) -> str:
    """One-line fingerprint for the collapsed provenance summary."""
    parts = []
    source = _mapping(manifest.get("source"))
    digest = source.get("digest")
    if isinstance(digest, str) and digest:
        parts.append(f"source {digest[:12]}")
    environment = _mapping(manifest.get("environment"))
    python = _mapping(environment.get("python"))
    version = python.get("version")
    if isinstance(version, str) and version:
        parts.append(f"Python {version}")
    created = manifest.get("created_utc")
    if isinstance(created, str) and created:
        parts.append(created)
    return ", ".join(parts)


def _manifest_caveats(manifest: Mapping[str, Any]) -> str:
    recorded = manifest.get("caveats")
    if not isinstance(recorded, list):
        return ""
    items = [
        f"<li>{_escaped_text(item, 800)}</li>"
        for item in recorded if isinstance(item, str) and item.strip()
    ]
    if not items:
        return ""
    return (
        '<h3>Caveats recorded with this run</h3><ul class="small">'
        + "".join(items) + "</ul>"
    )


def _implementations(rows: list[Mapping[str, Any]]) -> str:
    """Each candidate's recorded implementation provenance, as the lab reported it."""
    recorded: dict[str, list[str]] = {}
    for row in rows:
        candidate, implementation = row.get("candidate"), row.get("implementation")
        if isinstance(candidate, str) and isinstance(implementation, str) and implementation:
            known = recorded.setdefault(candidate, [])
            if implementation not in known:
                known.append(implementation)
    if not recorded:
        return "No implementation was recorded with the trial rows. "
    items = "".join(
        f"<li><code>{_esc(candidate)}</code>: {_escaped_text('; '.join(values), 800)}</li>"
        for candidate, values in recorded.items()
    )
    return f'<ul class="small">{items}</ul>'


_TRIAL_PROTOCOL = (
    "Every repetition generates the same workload from the experiment seed and runs each "
    "configured candidate once in a shuffled order. Each trial starts from a cold, empty receiver "
    "over the configured link and counts only after its delivered files verify."
)
_VERIFIED = (
    "A transfer that finished without error and whose delivered files matched their SHA-256 "
    "digests. Only verified transfers contribute to the throughput and time averages."
)


def _method_section(
    manifest: Mapping[str, Any], analysis: _Analysis, rows: list[Mapping[str, Any]],
) -> str:
    """Definitions, method notes and caveats, shown collapsed by default."""
    interval = _esc(analysis.interval_name)
    resamples = "an unrecorded number of" if analysis.resamples is None else f"{analysis.resamples:,}"
    seed = "an unrecorded seed" if analysis.seed is None else f"analysis seed {analysis.seed}"
    implementations = _implementations(rows)
    body = f"""<dl class="facts">
<dt>Trial protocol</dt>
<dd>{_TRIAL_PROTOCOL}</dd>
<dt>Verified trial</dt>
<dd>{_VERIFIED}</dd>
<dt>Verified / trials</dt>
<dd>Verified trials over all recorded trials for that candidate; failed trials stay in
the denominator, are excluded from every mean, and keep their recorded error in Appendix A.</dd>
<dt>Figure marks</dt>
<dd>In Figure 1a an open circle is one verified trial, a filled red circle is an outlier trial
outside the Tukey fences (1.5 interquartile ranges beyond the quartiles, but never closer than 10%
of the median; flagged only with four or more trials), the shaded box spans the interquartile
range and the dark bar marks the median; the
filled dot beneath is the mean and its whisker the {interval}. Figure 3 uses the same dot and
whisker for matched differences. Figures 4 and 5 use bars from zero, and Figure 4 stacks forward
overhead (split into lost, duplicate and header bytes when recorded) against reverse bytes in one
bar per candidate. A candidate or pair without a
measurement is labelled in place rather than drawn at zero. Figure 2a draws each trial's phases
as one bar on a clock shared by every trial. Figure 2b plots each trial's bytes in bins of 10 ms
or wider (at most 240 per trial, so a longer trial has proportionally wider bins): totals are
running sums of the bins, and rates are each bin's bytes divided by its width. Goodput bins count
first-time transfer payload as it reached the receiver, so retransmitted and duplicate bytes never
raise it. Aligning at the bulk start shifts each trial so its bulk
phase begins at zero, which compares transfer shapes regardless of setup time.</dd>
<dt>Transfer phases</dt>
<dd>Computed from the frames between the sender and receiver addresses in each trial's capture,
whatever the protocol. The bulk phase runs from the frame that brings the forward total to 5%
to the frame that brings it to 95%, so it carries the middle 90% of forward bytes. Setup is the
time from the first flow frame to the bulk start (connection, authentication, negotiation);
tail is the time from the bulk end to the last flow frame (final acknowledgements, commit,
teardown, and any stall). The largest idle gap is the longest silence between consecutive flow
frames in either direction. Phases describe the wire, not the adapter's <code>elapsed_s</code>;
a long tail with little traffic usually means the protocol was waiting, not sending.</dd>
<dt>Median and outliers</dt>
<dd>The median and quartiles describe the verified trials without assuming a symmetric spread.
Outlier trials remain in every mean and interval; they are flagged so a single unusual trial is
visible instead of silently moving the mean. Inspect its capture in Appendix A.</dd>
<dt>Mean goodput</dt>
<dd>Mean of delivered bytes divided by elapsed seconds across verified trials. Failed trials are
excluded, never treated as zero.</dd>
<dt>Mean transfer time</dt>
<dd>Mean <code>elapsed_s</code> of the verified trials. <code>elapsed_s</code> measures the client
adapter invocation only: connection, authentication and the file transfer itself. Lab provisioning,
capture startup and shutdown, and the receiver's post-transfer SHA-256 verification are outside it.
Failed trials are excluded.</dd>
<dt>{interval.capitalize()}</dt>
<dd>Percentile bootstrap interval of the mean over independent repetitions ({resamples}
resamples, seeded from {seed}; the experiment's <code>analysis</code> settings choose both and
the confidence level). Fewer than two verified trials, or fewer than two usable pairs, shows no
interval; equal observations produce a degenerate interval that is not evidence of certainty.</dd>
<dt>Wire bytes</dt>
<dd>Captured frame bytes each side transmitted, recorded at that side's own endpoint before the
emulated link: forward bytes are what the sender sent, reverse bytes what the receiver sent, both
including retransmissions and frames the link then dropped. A capture at the other endpoint
matches every frame, so lost frames are counted separately and checked against netem. These are
captured Ethernet frame lengths, not physical-link preamble or inter-frame overhead. The
mean is over verified trials where both directions were captured; a missing capture leaves the
value unrecorded rather than zero.</dd>
<dt>Forward overhead</dt>
<dd>Captured forward bytes minus delivered bytes, per trial, then averaged: link framing,
protocol headers, control exchanges and any payload the sender had to transmit more than once.
Frames the emulated loss then dropped are counted too, since the sender did transmit them. A
capture that records fewer forward bytes than were delivered is shown as the
negative number it is, flagged rather than clamped to zero. When recorded, it splits into
forward bytes estimated lost from the captures, payload bytes that reached the receiver after the same bytes had
already arrived, and the remainder (headers, framing and control), clamped at zero for display.</dd>
<dt>Reverse overhead</dt>
<dd>Every captured reverse byte. No payload travels receiver to sender in these experiments, so
the whole reverse direction is protocol cost: acknowledgements, window or checksum exchanges,
control replies and their framing. Reverse bytes are counted before emulated reverse loss, so they
are what the receiver transmitted, including frames that never reached the sender.</dd>
<dt>Overhead (% of delivered)</dt>
<dd>Forward plus reverse overhead over delivered bytes, per trial, then averaged. It is a cost
ratio, not a loss rate: 10% means the link carried a tenth more bytes than the payload.</dd>
<dt>Reverse share of overhead</dt>
<dd>Reverse overhead over total overhead, per trial, then averaged; trials with no overhead at all
are left out of that mean rather than counted as zero.</dd>
<dt>Reverse rate and reverse link used</dt>
<dd>Reverse bytes over the trial's elapsed seconds, averaged over trials, and that mean as a share
of the configured reverse <code>rate_Bps</code> in Table 6. It states how much of the return link
a candidate consumed while delivering the same payload; with no configured reverse rate, Figure 5
plots the rate itself and the share is left unrecorded.</dd>
<dt>Repetitions and seeds</dt>
<dd>Repetition r uses trial seed (experiment seed + r) modulo 2147483647 plus 1, identical across
candidates. The experiment seed fixes the generated files; the trial seed initializes the
emulator's random-loss generator. It does not fix an identical loss schedule or timing, because
the emulator applies loss to each flow's own traffic.</dd>
<dt>Paired differences</dt>
<dd>Differences between candidates on the same trial label, using only pairs where both sides
recorded a verified measurement. A pair whose recorded trial seeds differ cannot establish a
matched comparison and is excluded and counted. One trial label means the same generated workload
and the same configured shaping on both sides, not the same packet-loss sequence or timing: each
trial ran separately against a cold receiver.</dd>
<dt>Candidate implementations</dt>
<dd>{implementations}Implementation and transport differ together between candidates.</dd>
</dl>
<h3>Caveats</h3>
<ul class="small">
<li>Real timings vary between runs; the intervals describe the recorded repetitions of this
experiment, not a population of future runs.</li>
<li>An identical seed reproduces the same workload and the same configured link shaping. It does not
reproduce an identical packet-loss sequence or timing.</li>
<li>Intervals are exploratory and unadjusted for multiple comparisons; overlapping intervals are
not a significance test.</li>
<li>Candidates differ in implementation as well as transport, so a difference reflects both
together.</li>
<li>Only rows recorded by this experiment appear here; no other run is pooled with them.</li>
<li>Trial captures are raw packet captures of the lab link. A plaintext protocol's capture contains
its payload and any ephemeral per-trial lab credential it exchanged; no credential is recorded in
the results or the manifest. Protocol-specific caveats recorded with this run follow.</li>
<li>Reproduction runs from the saved run directory: it keeps the hashed ftlbench package and every
protocol module the candidates used under <code>source/</code>, and <code>requirements.txt</code>, and needs the Python environment
and native tools the manifest fingerprints (<code>source.digest</code>, the recorded tool and
library versions, the Python version in Appendix D). Protocol behaviour comes from that recorded
revision, not from unsaved local configuration.</li>
<li>This report is deterministic: recomputing it from the same results file yields the same summary
values and the same intervals.</li>
</ul>"""
    return body + _manifest_caveats(manifest)


def _reproduction_command(manifest: Mapping[str, Any], spec: Mapping[str, Any]) -> str:
    command = manifest.get("reproduction_command")
    if isinstance(command, str) and command.strip():
        return command.strip()
    experiment = None
    for key in ("experiment", "experiment_file", "experiment_path", "spec"):
        value = manifest.get(key)
        if isinstance(value, str) and value.strip():
            experiment = value.strip()
            break
    if experiment is None:
        experiment = "experiment.json"
    return f"python -m ftlbench run --experiment {experiment} --output NEWDIR"


_REGISTRY_URL = "ftlbench/reporting/comparison.py"


def render_report(
    spec: Mapping[str, Any],
    rows: Iterable[Mapping[str, Any]],
    statistics: Mapping[str, Any],
    manifest: Mapping[str, Any] | None = None,
    *,
    timelines: Mapping[str, Any] | None = None,
) -> str:
    """Self-contained HTML comparison for one experiment's rows and their statistics.

    ``statistics`` is the output of :func:`ftlbench.reporting.statistics.analyze`
    over the same rows, as written to ``statistics.json``. ``timelines`` maps a
    row's run-relative ``timeline`` path to that trial's ``timeline.json``.
    """
    if not isinstance(spec, Mapping):
        raise ValueError("spec must be a mapping")
    manifest = {} if manifest is None else manifest
    if not isinstance(manifest, Mapping):
        raise ValueError("manifest must be a mapping")
    row_list = list(rows)
    for index, row in enumerate(row_list):
        if not isinstance(row, Mapping):
            raise ValueError(f"row {index} must be a mapping")

    analysis = _Analysis(statistics, _scenario(spec))
    order = _protocol_order(spec, analysis)
    records = analysis.candidates
    successful_total = sum(_integer(record.get("trials_ok")) or 0 for record in records.values())
    failed_total = sum(
        (_integer(record.get("trials_total")) or 0) - (_integer(record.get("trials_ok")) or 0)
        for record in records.values()
    )
    unrun = [protocol for protocol in order if protocol not in records]
    completeness = _completeness(spec, row_list)
    repetitions = completeness["repetitions"]
    planned = completeness["planned"]
    incomplete = completeness["incomplete"] or bool(unrun)

    name = spec.get("name")
    named = isinstance(name, str) and bool(name)
    kind = "Measured comparison"
    title = f"{kind}: {name}" if named else kind
    heading = name if named else kind

    meta = []
    if order:
        meta.append(f'{_plural(len(order), "candidate")}: {", ".join(order)}')
    if repetitions is not None:
        meta.append(_plural(repetitions, "repetition"))
    if planned is None:
        trials = (
            f"{successful_total} verified of "
            f'{_plural(completeness["recorded"], "recorded trial")}'
        )
    else:
        trials = f'{successful_total} verified of {_plural(planned, "planned trial")}'
    if failed_total:
        trials += f", {failed_total} failed"
    meta.append(trials)
    seed = _integer(spec.get("seed"))
    if seed is not None:
        meta.append(f"seed {seed}")
    created = manifest.get("created_utc")
    if isinstance(created, str) and created.strip():
        meta.append(created.strip())

    notices = []
    if incomplete:
        if planned is not None:
            missing = max(planned - completeness["recorded"], 0)
            detail = (
                f'{completeness["recorded"]} of {_plural(planned, "planned trial")} recorded '
                f'({_plural(len(completeness["candidates"]), "configured candidate")} x '
                f'{_plural(repetitions, "repetition")}); {missing} did not run'
            )
        else:
            detail = (
                f'{_plural(completeness["recorded"], "trial")} recorded for '
                f'{_plural(len(completeness["candidates"]), "configured candidate")}, and the '
                "configured repetition count was not recorded"
            )
        if unrun:
            detail += f"; no rows at all for {', '.join(unrun)}"
        notices.append(
            f"<p><strong>Incomplete experiment.</strong> {_esc(detail)}. Configured candidates "
            "with no recorded rows are shown as not run instead of dropped, the means below are "
            "provisional, and no candidate is declared best.</p>"
        )
    if failed_total:
        phases: dict[str, int] = {}
        for row in row_list:
            if not succeeded(row):
                phase = row.get("failure_phase")
                label = phase if isinstance(phase, str) and phase else "unclassified"
                phases[label] = phases.get(label, 0) + 1
        breakdown = ", ".join(f"{label}: {count}" for label, count in sorted(phases.items()))
        notices.append(
            f'<p><strong>{_plural(failed_total, "failed trial")}</strong> ({_esc(breakdown)}). '
            "Failures are excluded from every mean and interval and are listed with their phase and "
            "recorded error in Appendix A, so no candidate is judged only on the trials that survived.</p>"
        )
    cleanup = [row for row in row_list if isinstance(row.get("cleanup_errors"), list) and row["cleanup_errors"]]
    if cleanup:
        notices.append(
            f"<p><strong>Lab cleanup reported errors in {_plural(len(cleanup), 'trial')}.</strong> "
            "The measurements stand, but a receiver, capture or link may not have shut down cleanly; "
            "the errors are in each trial's record in Appendix A and its lab.log.</p>"
        )
    outliers = [
        f"{protocol} trial{'s' if len(trials) > 1 else ''} {', '.join(str(trial) for trial in trials)}"
        for protocol in order
        if (trials := _trial_list(analysis.summary(protocol, "goodput_Bps").get("outlier_trials")))
    ]
    if outliers:
        notices.append(
            "<p><strong>Outlier goodput outside the Tukey fences (Figure 1a):</strong> "
            f"{_esc('; '.join(outliers))}. Outliers stay in every mean; compare the median and "
            "inspect their captures in Appendix A before reading the means.</p>"
        )
    notice = f'<div class="notice">{"".join(notices)}</div>' if notices else ""

    try:
        spec_json = json.dumps(spec, indent=2, sort_keys=True, default=str)
    except (TypeError, ValueError):
        spec_json = "spec could not be serialized"

    if planned is None:
        status_note = (
            f"{successful_total} verified of {successful_total + failed_total} recorded trials"
        )
    else:
        status_note = (
            f"{successful_total} verified of {planned} planned trials, "
            f"{completeness['recorded']} recorded"
        )
    counts = "; ".join(
        f"{protocol}: not run" if protocol not in records
        else f"{protocol}: {records[protocol].get('trials_ok')}/"
             f"{records[protocol].get('trials_total')} verified"
        for protocol in order
    )
    command = _reproduction_command(manifest, spec)
    return _PAGE.format(
        title=html.escape(title, quote=True),
        heading=html.escape(heading, quote=True),
        meta=html.escape(" \u00b7 ".join(meta), quote=True),
        notice=notice,
        goodput_figure=_goodput_figure(analysis, order, incomplete),
        comparison_table=_comparison_table(analysis, order, repetitions, incomplete),
        delivery_figure=_delivery_figure(analysis, order, spec),
        conditions_band=_conditions_band(spec),
        timelines=_timeline_section(analysis, order, row_list, timelines or {}),
        differences=_paired_section(analysis),
        overhead=_overhead_section(analysis, spec, order),
        conditions=_conditions(spec),
        trials=_trials_section(row_list, order),
        workload=_workload_table(spec),
        spec_json=html.escape(spec_json, quote=True),
        provenance=_provenance(manifest),
        provenance_hint=html.escape(_provenance_hint(manifest), quote=True),
        method=_method_section(manifest, analysis, row_list),
        command=html.escape(command, quote=True),
        reproduction_note=_reproduction_note(),
        style=_STYLE,
        registry=_REGISTRY_URL,
        trials_summary=html.escape(f"{status_note}; {counts}", quote=True),
        script=_asset("report.js"),
    )


def _reproduction_note() -> str:
    """How the saved run directory reproduces the setup, and what it cannot repeat."""
    return (
        '<p class="note">Run this from the saved run directory. The same seed regenerates the '
        "same workload and the same configured shaping, but not the same timings or packet-loss "
        "sequence (Appendix E).</p>"
    )


_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{style}</style>
</head>
<body>
<a class="skip" href="#results">Skip to results</a>
<div class="page">
<nav class="toc" aria-label="Contents">
<p class="toc-head">Sections</p>
<ol>
<li><a href="#results">Results</a></li>
<li><a href="#timelines">Trial timelines</a></li>
<li><a href="#differences">Differences</a></li>
<li><a href="#overhead">Wire overhead</a></li>
<li><a href="#conditions">Conditions</a></li>
<li><a href="#reproduce">Reproduce</a></li>
</ol>
<p class="toc-head">Appendices</p>
<ol class="appendix">
<li><a href="#trials">Trial records</a></li>
<li><a href="#workload">Workload files</a></li>
<li><a href="#spec">Experiment spec</a></li>
<li><a href="#provenance">Versions</a></li>
<li><a href="#method">Method</a></li>
</ol>
</nav>
<main>
<header>
<p class="kicker">FTL Bench &middot; measured comparison</p>
<h1>{heading}</h1>
<p class="meta">{meta}</p>
{conditions_band}
{notice}
</header>

<section id="results">
<h2><span class="num">1</span>Results</h2>
<p class="lede">How quickly each candidate delivered the same files over the same link. Goodput is
delivered file bytes per second, so higher is better; times are seconds, so lower is better. Each
candidate keeps one colour in every table and in the timeline explorer; hover an underlined term for
its meaning.</p>
{goodput_figure}
{comparison_table}
{delivery_figure}
</section>

<section id="timelines">
<h2><span class="num">2</span>Trial timelines</h2>
<p class="lede">Where each trial spent its time: setting up, moving the bulk of the data, and
finishing off.</p>
{timelines}
</section>

<section id="differences">
<h2><span class="num">3</span>Differences between candidates</h2>
<p class="lede">Head to head: how much more goodput one candidate had than another, comparing trials
that ran with the same seed.</p>
{differences}
</section>

<section id="overhead">
<h2><span class="num">4</span>Wire overhead</h2>
<p class="lede">What each candidate put on the link besides the files themselves: headers,
acknowledgements, control messages and retransmissions. Less overhead leaves more of the link for
data.</p>
{overhead}
</section>

<section id="conditions">
<h2><span class="num">5</span>Conditions</h2>
<p class="lede">The emulated network and the workload; every candidate ran under the same
settings.</p>
{conditions}
<p class="note">Appendix E states the trial protocol.</p>
</section>

<section id="reproduce">
<h2><span class="num">6</span>Reproduce</h2>
<div class="copyable"><pre>{command}</pre></div>
{reproduction_note}
</section>

<section id="appendices">
<h2>Appendices</h2>
<details>
<summary>A. Trial records <span class="muted">({trials_summary})</span></summary>
<div class="appendix-body" id="trials">{trials}</div>
</details>
<details>
<summary>B. Generated workload files</summary>
<div class="appendix-body" id="workload">{workload}</div>
</details>
<details>
<summary>C. Resolved experiment spec</summary>
<div class="appendix-body" id="spec"><pre>{spec_json}</pre></div>
</details>
<details>
<summary>D. Versions and provenance <span class="muted">({provenance_hint})</span></summary>
<div class="appendix-body" id="provenance">{provenance}</div>
</details>
<details>
<summary>E. Method, definitions and caveats</summary>
<div class="appendix-body" id="method">{method}</div>
</details>
</section>

<footer class="page-foot">Generated by <code>ftlbench</code> using <code>{registry}</code>.
Self-contained: no external scripts, styles or fonts. Every figure except the timeline explorer is
static SVG; the explorer is drawn by the inline script below.</footer>
</main>
</div>
<script>{script}</script>
</body>
</html>
"""


__all__ = ["render_report"]

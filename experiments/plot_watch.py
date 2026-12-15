#!/usr/bin/env python3
"""Plot a `lingerscan watch` JSON file: copies of the marker over time, with events.

Usage:
    python3 experiments/plot_watch.py results/keepassxc-20261217-101500.json [-o out.png]

Writes PNG (for the report) and SVG (for slides) next to the input unless -o is given.
Requires matplotlib (Fedora: sudo dnf install python3-matplotlib).
"""

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Categorical slots 1-2 of the validated palette (light surface), text and grid inks.
COMPLETE = "#257de0"   # blue
FRAGMENTS = "#f47230"  # orange: below 3:1 on white, so it is also dashed and labelled
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e5e5e5"
SURFACE = "#ffffff"


def load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("mode") != "watch":
        sys.exit(f"{path}: not a 'lingerscan watch' result")
    return data


def plot(data, out_base):
    samples = data["samples"]
    if not samples:
        sys.exit("no samples to plot")

    t = [s["t"] for s in samples]
    duration = t[-1] if t[-1] > 0 else 1
    minutes = duration > 300
    scale = 60 if minutes else 1
    x = [v / scale for v in t]
    complete = [s["complete"] for s in samples]
    fragments = [s["fragments"] for s in samples]
    show_fragments = any(fragments) or data["needle"].get("partial", 0) > 0

    plt.rcParams.update({
        "font.family": "DejaVu Sans",  # has Cyrillic
        "font.size": 10,
        "axes.edgecolor": TEXT_2,
        "axes.labelcolor": TEXT,
        "xtick.color": TEXT_2,
        "ytick.color": TEXT_2,
    })
    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)

    # Steps: the count holds until the next scan; it does not change gradually.
    ax.plot(x, complete, drawstyle="steps-post", color=COMPLETE, linewidth=2, label="полные копии")
    if show_fragments:
        ax.plot(x, fragments, drawstyle="steps-post", color=FRAGMENTS, linewidth=2, linestyle=(0, (4, 2)),
                label="фрагменты")

    top = max(max(complete), max(fragments) if show_fragments else 0, 1)
    ax.set_ylim(-top * 0.03, top * 1.25 + 0.5)  # lift the zero line off the axis
    ax.set_xlim(0, x[-1])
    ax.yaxis.get_major_locator().set_params(integer=True)

    # Events: dotted verticals in a text ink, label at the top.
    for e in data.get("events", []):
        ex = e["t"] / scale
        ax.axvline(ex, color=TEXT_2, linewidth=1, linestyle=":", zorder=1)
        ax.annotate(e["label"], xy=(ex, 1), xycoords=("data", "axes fraction"), xytext=(3, -4),
                    textcoords="offset points", rotation=90, va="top", ha="left", fontsize=9, color=TEXT)

    # Direct labels at line ends, in the text ink (identity comes from the line beside it).
    pad = (x[-1] - x[0]) * 0.01
    ends = [[complete[-1], f"полные: {complete[-1]}"]]
    if show_fragments:
        ends.append([fragments[-1], f"фрагменты: {fragments[-1]}"])
    if len(ends) == 2 and abs(ends[0][0] - ends[1][0]) < top * 0.12:  # pull apart to avoid a collision
        hi, lo = (ends[0], ends[1]) if ends[0][0] >= ends[1][0] else (ends[1], ends[0])
        mid = (hi[0] + lo[0]) / 2
        hi[0], lo[0] = mid + top * 0.06, mid - top * 0.06
    for y, text in ends:
        ax.annotate(text, xy=(x[-1] + pad, y), annotation_clip=False, va="center", fontsize=9, color=TEXT)

    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.set_xlabel("время, мин" if minutes else "время, с")
    ax.set_ylabel("число копий маркера")
    if show_fragments:
        ax.legend(loc="upper left", bbox_to_anchor=(0, -0.16), ncol=2, frameon=False, fontsize=9)

    target = data["target"]
    needle = data["needle"]
    ax.set_title(f"{target['name']} (PID {target['pid']})", loc="left", fontsize=12, color=TEXT, pad=18)
    subtitle = f"маркер {needle['masked']}, интервал {data['interval_s']:g} с"
    if needle.get("partial"):
        subtitle += f", фрагменты от {needle['partial']} символов"
    ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=9, color=TEXT_2)

    fig.tight_layout()
    fig.subplots_adjust(right=0.86)
    written = []
    for ext in ("png", "svg"):
        path = out_base.with_suffix("." + ext)
        fig.savefig(path, facecolor=SURFACE)
        written.append(str(path))
    plt.close(fig)
    return written


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("json", type=Path)
    ap.add_argument("-o", "--output", type=Path, help="output path (extension ignored; PNG and SVG are written)")
    args = ap.parse_args()

    data = load(args.json)
    out = args.output or args.json
    for path in plot(data, out.with_suffix("")):
        print("written", path)

    # Text table for the report / when the figure is not available.
    print(f"\n{'событие':<20} {'t, с':>8} {'копий':>6} {'исчезли через, с':>17}")
    for e in data.get("events", []):
        gone = "—" if e["gone_after_s"] is None else f"{e['gone_after_s']:.1f}"
        print(f"{e['label']:<20} {e['t']:>8.1f} {e['copies_at']:>6} {gone:>17}")


if __name__ == "__main__":
    main()

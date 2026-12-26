# SPDX-License-Identifier: AGPL-3.0-only
"""Write the CooperPear logo SVGs.

Usage: python build.py path/to/bricolage-grotesque-latin-wght-normal.woff2
Needs: fonttools, brotli. The wordmark is saved as outlines, so the SVGs need no font.
"""
import pathlib
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

INK, FROST, PEAR, WHITE = "#14213A", "#E4EDF3", "#C7D23C", "#FFFFFF"
SHADE, STEM = "#A3AD2E", "#B8703C"
OUT = pathlib.Path(__file__).parent

HEAD = "M-1 68C2 55 9.6 49 11.4 38C13.4 25 19 16 32 16C45 16 50.6 25 52.6 38C54.4 49 62 55 65 68Z"
STEM_PATH = "M29.6 18C29.6 11.5 31.4 7.6 34.6 4L40.2 7.2C37 10.4 35.6 13.6 35.6 18Z"


def eye(cx, cy, r, ink, white, lid):
    """Round eye with the lid down to the middle."""
    return (
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{white}"/>'
        f'<path d="M{cx - r} {cy}A{r} {r} 0 0 1 {cx + r} {cy}Z" fill="{lid}"/>'
        f'<path d="M{cx - 2.9} {cy}A2.9 3.3 0 0 0 {cx + 2.9} {cy}Z" fill="{ink}"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{ink}" stroke-width="1.8"/>'
        f'<path d="M{cx - r} {cy}H{cx + r}" stroke="{ink}" stroke-width="2.2"/>'
    )


def face(ink, white, lid):
    return (
        eye(24.2, 37, 6.3, ink, white, lid)
        + eye(40.4, 37, 6.3, ink, white, lid)
        + f'<g fill="none" stroke="{ink}" stroke-linecap="round">'
        '<path d="M19 27.4L28.6 28" stroke-width="3.2"/>'
        '<path d="M36 25.4Q40.6 22 45 25.2" stroke-width="3.2"/>'
        '<path d="M26 51.4Q32 49.8 38.4 50.2" stroke-width="2.4"/></g>'
    )


def icon(tile):
    outline = "" if tile == INK else f' stroke="{INK}" stroke-width="2.6" stroke-linejoin="round"'
    return (
        '<clipPath id="t"><rect width="64" height="64" rx="14"/></clipPath>'
        f'<g clip-path="url(#t)"><rect width="64" height="64" fill="{tile}"/>'
        f'<path d="{STEM_PATH}" fill="{STEM}"{outline}/>'
        f'<path d="{HEAD}" fill="{PEAR}"/>'
        f'<path d="M-1 68C2 55 9.6 49 11.4 38C13.4 25 19 16 32 16C21 19 18 28 16.8 39C15.6 50 9 56 8 68Z" fill="{SHADE}"/>'
        + (f'<path d="{HEAD}" fill="none"{outline}/>' if outline else "")
        + face(INK, WHITE, SHADE) + "</g>"
    )


def small():
    """16 pixel grid. Fewer, bigger parts, on whole pixels."""
    return (
        '<clipPath id="s"><rect width="16" height="16" rx="3"/></clipPath><g clip-path="url(#s)">'
        f'<rect width="16" height="16" fill="{INK}"/>'
        f'<path d="M7 5V2.5L9 1V5Z" fill="{STEM}"/>'
        f'<path d="M1 16C1.4 13 3 12 3 9C3 5.6 4.6 4 8 4C11.4 4 13 5.6 13 9C13 12 14.6 13 15 16Z" fill="{PEAR}"/>'
        f'<path d="M4 8H7V10H4ZM9 8H12V10H9Z" fill="{WHITE}"/>'
        f'<path d="M4 7H7V8H4ZM9 7H12V8H9ZM5 8H6.5V9.5H5ZM10 8H11.5V9.5H10ZM6 12H10V13H6Z" fill="{INK}"/></g>'
    )


def mono(colour):
    """One colour. The head is a real hole, so any background shows through."""
    return (
        '<mask id="m"><rect width="64" height="64" rx="14" fill="#fff"/>'
        f'<path d="{STEM_PATH}" fill="#000"/><path d="{HEAD}" fill="#000"/>'
        f'{face("#fff", "#000", "#000")}</mask>'
        f'<rect width="64" height="64" rx="14" fill="{colour}" mask="url(#m)"/>'
    )


def wordmark(font_path, size):
    font = instantiateVariableFont(TTFont(font_path), {"wght": 700})
    glyphs, cmap = font.getGlyphSet(), font.getBestCmap()
    scale = size / font["head"].unitsPerEm
    pen, x = SVGPathPen(glyphs, ntos=lambda n: f"{n:.2f}".rstrip("0").rstrip(".")), 0
    for char in "CooperPear":
        name = cmap[ord(char)]
        glyphs[name].draw(TransformPen(pen, (scale, 0, 0, -scale, x, 0)))
        x += (glyphs[name].width - 0.012 * font["head"].unitsPerEm) * scale
    return pen.getCommands(), x


def svg(name, width, height, body):
    title = "CooperPear"
    (OUT / name).write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" role="img" aria-label="{title}">'
        f"<!-- SPDX-License-Identifier: LicenseRef-CooperPear-Brand --><title>{title}</title>{body}</svg>\n"
    )


def main():
    text, width = wordmark(sys.argv[1], 46)

    def logo(mark, colour):
        return f'{mark}<path transform="translate(78 47.5)" fill="{colour}" d="{text}"/>'

    total = round(78 + width + 1)
    svg("icon.svg", 64, 64, icon(INK))
    svg("icon-on-dark.svg", 64, 64, icon(FROST))
    svg("icon-16.svg", 16, 16, small())
    svg("icon-one-colour.svg", 64, 64, mono(INK))
    svg("logo.svg", total, 64, logo(icon(INK), INK))
    svg("logo-on-dark.svg", total, 64, logo(icon(FROST), FROST))
    svg("logo-one-colour.svg", total, 64, logo(mono(INK), INK))
    svg("logo-one-colour-white.svg", total, 64, logo(mono(WHITE), WHITE))


if __name__ == "__main__":
    main()

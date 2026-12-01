"""Draws the pingocchio wordmark, mark and icon as plain SVG. No dependencies.

    python3 assets/brand.py assets web/index.html

The second argument is optional: the dashboard page, whose favicon and header
wordmark sit between brand markers and are rewritten in place.

The letters are built from one ring and one stroke, so nothing here is a
typeface. The last o is an eye ("occhio" is Italian for eye) and its nose
keeps growing: ping says the line is fine, and ping lies.
"""
import math
import sys

PLUM, PAPER, SUN, NOSE = "#20123a", "#ffffff", "#ffd23f", "#ff3b4e"

W = 23.0   # stroke
R = 39.0   # ring radius, to the middle of the stroke
RN = 35.0  # arch radius of n and h, a touch narrower than the ring
EXT = 60.0 # how far ascenders and descenders run past the ring
GAP = {"rr": 9.0, "rs": 14.0, "sr": 14.0, "ss": 21.0}  # clear space between letters by the shapes that face each other


def f(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


def ring(x):
    return f"M{f(x)} 0a{f(R)} {f(R)} 0 1 0 {f(2 * R)} 0a{f(R)} {f(R)} 0 1 0 {f(-2 * R)} 0"


def glyph(ch, x):
    """Returns (stroked path, filled dots, width, left side, right side)."""
    if ch == "o":
        return ring(x), [], 2 * R, "r", "r"
    if ch == "c":
        a = math.radians(44)
        ex, ey = x + R + R * math.cos(a), R * math.sin(a)
        return f"M{f(ex)} {f(-ey)}A{f(R)} {f(R)} 0 1 0 {f(ex)} {f(ey)}", [], R + R * math.cos(a) - 3, "r", "r"
    if ch == "p":
        return f"M{f(x)} {f(-R)}V{f(R + EXT)}" + ring(x), [], 2 * R, "s", "r"
    if ch == "i":
        return f"M{f(x)} {f(-R)}V{f(R)}", [(x, -R - 37, W * 0.62)], 0, "s", "s"
    if ch in "nh":
        top = -R - EXT if ch == "h" else -R
        cy = -R + RN
        return (f"M{f(x)} {f(top)}V{f(R)}M{f(x)} {f(cy)}a{f(RN)} {f(RN)} 0 0 1 {f(2 * RN)} 0V{f(R)}"), [], 2 * RN, "s", "s"
    if ch == "g":
        a = math.radians(152)
        ex, ey = x + R + R * math.cos(a), EXT + R * math.sin(a)
        return (ring(x) + f"M{f(x + 2 * R)} {f(-R)}V{f(EXT)}A{f(R)} {f(R)} 0 0 1 {f(ex)} {f(ey)}"), [], 2 * R, "r", "s"
    raise ValueError(ch)


def wordmark(ink, nose_len=2.9 * R):
    x, paths, dots, prev = 0.0, [], [], None
    word = "pingocchio"
    for i, ch in enumerate(word):
        _, _, _, left, _ = glyph(ch, 0)
        if prev:
            x += GAP[prev + left] + W
        d, dd, width, _, right = glyph(ch, x)
        paths.append(d)
        dots += dd
        if i == len(word) - 1:
            eye = (x + R + 0.2 * R, -0.03 * R, 0.36 * R)
            nose = (x + 2 * R, x + 2 * R + nose_len)
        x += width
        prev = right
    left, right = -W / 2, nose[1] + W / 2
    top, bottom = -R - EXT - W / 2, R + EXT + W / 2
    pad = 6
    box = f"{f(left - pad)} {f(top - pad)} {f(right - left + 2 * pad)} {f(bottom - top + 2 * pad)}"
    body = (f'<path d="M{f(nose[0])} 0H{f(nose[1])}" stroke="{NOSE}" stroke-width="{f(W)}" stroke-linecap="round" fill="none"/>'
            f'<path d="{"".join(paths)}" stroke="{ink}" stroke-width="{f(W)}" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'
            + "".join(f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{ink}"/>' for cx, cy, r in dots + [eye]))
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{box}" role="img" aria-label="pingocchio">{body}</svg>\n', box, body


def icon():
    """The eye and its nose on a square. The nose runs off the edge: it is
    still growing."""
    r, w, cx, cy = 13.5, 5.6, 22.0, 32.0
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="pingocchio">'
            '<clipPath id="r"><rect width="64" height="64" rx="15"/></clipPath>'
            f'<g clip-path="url(#r)"><rect width="64" height="64" fill="{SUN}"/>'
            f'<path d="M{f(cx + r)} {f(cy)}H80" stroke="{NOSE}" stroke-width="{f(w)}" fill="none"/>'
            f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{PAPER}" stroke="{PLUM}" stroke-width="{f(w)}"/>'
            f'<circle cx="{f(cx + 0.28 * r)}" cy="{f(cy - 0.02 * r)}" r="{f(0.42 * r)}" fill="{PLUM}"/></g></svg>\n')


def inline():
    """The header wordmark for the dashboard: it takes the page's text colour,
    and its nose is drawn at full length so the page can show as much of it
    as the verdict deserves."""
    _, box, body = wordmark("currentColor", nose_len=5.2 * R)
    body = body.replace(f'stroke="{NOSE}"', 'class="nose" pathLength="100"', 1)
    return f'<svg viewBox="{box}" aria-hidden="true">{body}</svg>'


def favicon():
    svg = icon().strip().replace(' role="img" aria-label="pingocchio"', "")
    return '<link rel="icon" href="data:image/svg+xml,' + svg.replace('"', "'").replace("#", "%23").replace("<", "%3C").replace(">", "%3E") + '">'


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "assets"
    for name, ink in (("wordmark", PLUM), ("wordmark-dark", PAPER)):
        svg, box, _ = wordmark(ink)
        open(f"{out}/{name}.svg", "w").write(svg)
    open(f"{out}/icon.svg", "w").write(icon())
    print("wrote wordmark.svg, wordmark-dark.svg, icon.svg; wordmark viewBox", box)
    if len(sys.argv) > 2:
        import re
        page = open(sys.argv[2]).read()
        for key, new in (("favicon", favicon()), ("wordmark", inline())):
            page, n = re.subn(rf"(<!--brand:{key}-->).*?(<!--/brand:{key}-->)", lambda m: m.group(1) + new + m.group(2), page, flags=re.S)
            if n != 1:
                sys.exit(f"{sys.argv[2]}: expected one brand:{key} marker pair, found {n}")
        open(sys.argv[2], "w").write(page)
        print("updated", sys.argv[2])

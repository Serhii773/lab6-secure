import math
import random
import secrets

# Гліфи на сітці 4x6 (x: 0..4, y: 0..6). Кожен гліф - список ламаних.
# Неоднозначні символи (0/O, 1/I, 5/S, 8/B, 2/Z, 6/G) свідомо не використовуються.
GLYPHS = {
    "A": [[(0, 6), (2, 0), (4, 6)], [(1, 3.5), (3, 3.5)]],
    "C": [[(4, 1), (3, 0), (1, 0), (0, 1), (0, 5), (1, 6), (3, 6), (4, 5)]],
    "D": [[(0, 0), (0, 6), (2.5, 6), (4, 4.5), (4, 1.5), (2.5, 0), (0, 0)]],
    "E": [[(4, 0), (0, 0), (0, 6), (4, 6)], [(0, 3), (3, 3)]],
    "F": [[(4, 0), (0, 0), (0, 6)], [(0, 3), (3, 3)]],
    "H": [[(0, 0), (0, 6)], [(4, 0), (4, 6)], [(0, 3), (4, 3)]],
    "J": [[(4, 0), (4, 5), (3, 6), (1, 6), (0, 5)]],
    "K": [[(0, 0), (0, 6)], [(4, 0), (0, 3.5)], [(1.3, 2.7), (4, 6)]],
    "L": [[(0, 0), (0, 6), (4, 6)]],
    "M": [[(0, 6), (0, 0), (2, 3), (4, 0), (4, 6)]],
    "N": [[(0, 6), (0, 0), (4, 6), (4, 0)]],
    "P": [[(0, 6), (0, 0), (3, 0), (4, 1), (4, 2), (3, 3), (0, 3)]],
    "R": [[(0, 6), (0, 0), (3, 0), (4, 1), (4, 2), (3, 3), (0, 3)], [(2, 3), (4, 6)]],
    "T": [[(0, 0), (4, 0)], [(2, 0), (2, 6)]],
    "U": [[(0, 0), (0, 5), (1, 6), (3, 6), (4, 5), (4, 0)]],
    "V": [[(0, 0), (2, 6), (4, 0)]],
    "W": [[(0, 0), (1, 6), (2, 2), (3, 6), (4, 0)]],
    "X": [[(0, 0), (4, 6)], [(4, 0), (0, 6)]],
    "Y": [[(0, 0), (2, 3), (4, 0)], [(2, 3), (2, 6)]],
    "3": [[(0, 0), (4, 0), (2, 2.5), (3, 2.5), (4, 3.5), (4, 5), (3, 6), (1, 6), (0, 5)]],
    "4": [[(3, 6), (3, 0), (0, 4), (4, 4)]],
    "7": [[(0, 0), (4, 0), (1.5, 6)]],
    "9": [[(4, 3), (1, 3), (0, 2), (0, 1), (1, 0), (3, 0), (4, 1), (4, 5), (3, 6), (0, 6)]],
}
ALPHABET = "".join(GLYPHS)

WIDTH, HEIGHT = 220, 80
COLORS = ["#1f3a93", "#8e2c2c", "#1d6b45", "#5b2c83", "#7a4b00", "#20504f"]


def random_text(length: int = 5) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def _path(points):
    head, *tail = points
    return f"M{head[0]:.1f},{head[1]:.1f}" + "".join(f" L{x:.1f},{y:.1f}" for x, y in tail)


def render_svg(text: str) -> str:
    rnd = random.SystemRandom()
    unit = 6.5                      # пікселів на одиницю сітки
    wave_a = rnd.uniform(3, 6)      # амплітуда хвилі
    wave_f = rnd.uniform(0.03, 0.06)
    wave_p = rnd.uniform(0, math.tau)
    parts = []

    # Фонові шумові криві
    for _ in range(6):
        c = rnd.choice(COLORS)
        x0, y0 = 0, rnd.uniform(0, HEIGHT)
        x3, y3 = WIDTH, rnd.uniform(0, HEIGHT)
        parts.append(
            f'<path d="M{x0},{y0:.1f} C{rnd.uniform(40, 100):.1f},{rnd.uniform(-20, 100):.1f} '
            f'{rnd.uniform(120, 180):.1f},{rnd.uniform(-20, 100):.1f} {x3},{y3:.1f}" '
            f'stroke="{c}" stroke-width="{rnd.uniform(1, 2.2):.1f}" fill="none" opacity="0.55"/>'
        )

    step = (WIDTH - 30) / len(text)
    for i, ch in enumerate(text):
        angle = math.radians(rnd.uniform(-28, 28))
        scale = rnd.uniform(0.9, 1.2)
        cx = 15 + step * i + step / 2 + rnd.uniform(-4, 4)
        cy = HEIGHT / 2 + rnd.uniform(-7, 7)
        cos_a, sin_a = math.cos(angle), math.sin(angle)
        color = rnd.choice(COLORS)
        for stroke in GLYPHS[ch]:
            pts = []
            for gx, gy in stroke:
                # центр гліфа (2,3) -> 0,0, тремтіння точок
                x = (gx - 2 + rnd.uniform(-0.25, 0.25)) * unit * scale
                y = (gy - 3 + rnd.uniform(-0.25, 0.25)) * unit * scale
                rx = x * cos_a - y * sin_a + cx
                ry = x * sin_a + y * cos_a + cy
                ry += wave_a * math.sin(rx * wave_f + wave_p)
                pts.append((rx, ry))
            parts.append(
                f'<path d="{_path(pts)}" stroke="{color}" stroke-width="{rnd.uniform(2.6, 3.6):.1f}" '
                f'fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
            )

    # Перекреслювальні лінії поверх тексту та шумові точки
    for _ in range(3):
        c = rnd.choice(COLORS)
        parts.append(
            f'<line x1="{rnd.uniform(0, 40):.1f}" y1="{rnd.uniform(15, 65):.1f}" '
            f'x2="{rnd.uniform(180, 220):.1f}" y2="{rnd.uniform(15, 65):.1f}" '
            f'stroke="{c}" stroke-width="1.6" opacity="0.8"/>'
        )
    for _ in range(70):
        parts.append(
            f'<circle cx="{rnd.uniform(0, WIDTH):.1f}" cy="{rnd.uniform(0, HEIGHT):.1f}" '
            f'r="{rnd.uniform(0.6, 1.8):.1f}" fill="{rnd.choice(COLORS)}" opacity="0.6"/>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
        f'viewBox="0 0 {WIDTH} {HEIGHT}"><rect width="100%" height="100%" fill="#f4f1ea"/>'
        + "".join(parts) + "</svg>"
    )

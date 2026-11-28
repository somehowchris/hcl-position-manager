"""Validate the Glacier Ledger palette: gamut, WCAG contrast, CVD separation (Machado 2009, severity 1)."""
import math, itertools, sys

def oklch_to_oklab(L, C, h):
    hr = math.radians(h)
    return L, C * math.cos(hr), C * math.sin(hr)

def oklab_to_lin(L, a, b):
    l_ = L + 0.3963377774 * a + 0.2158037573 * b
    m_ = L - 0.1055613458 * a - 0.0638541728 * b
    s_ = L - 0.0894841775 * a - 1.2914855480 * b
    l, m, s = l_ ** 3, m_ ** 3, s_ ** 3
    return (4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
            -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
            -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s)

def lin_to_oklab(r, g, b):
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = [math.copysign(abs(x) ** (1 / 3), x) for x in (l, m, s)]
    return (0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
            1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
            0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_)

def enc(c):
    c = min(max(c, 0), 1)
    return 12.92 * c if c <= 0.0031308 else 1.055 * c ** (1 / 2.4) - 0.055

def hexof(lin):
    return '#' + ''.join(f'{round(enc(c) * 255):02x}' for c in lin)

def in_gamut(lin):
    return all(-0.0005 <= c <= 1.0005 for c in lin)

def lum(lin):
    r, g, b = [min(max(c, 0), 1) for c in lin]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b

def contrast(a, b):
    la, lb = lum(a), lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)

MACHADO = {
    'protan': [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
    'deutan': [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
    'tritan': [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]],
}

def sim(lin, kind):
    if kind == 'normal':
        return lin
    m = MACHADO[kind]
    return tuple(min(max(sum(m[i][j] * lin[j] for j in range(3)), 0), 1) for i in range(3))

def de_ok(a, b):
    A, B = lin_to_oklab(*a), lin_to_oklab(*b)
    return math.dist(A, B)

def col(L, C, h):
    return oklab_to_lin(*oklch_to_oklab(L, C, h))

THEMES = {
 'light': {
  'canvas': (0.975, 0.004, 85), 'well': (0.952, 0.006, 250), 'surface': (0.993, 0.002, 85), 'raised': (1.0, 0, 0),
  'ink': (0.20, 0.012, 255), 'ink-2': (0.43, 0.012, 255), 'ink-3': (0.52, 0.010, 255), 'hairline': (0.885, 0.006, 255),
  'signal-core': (0.80, 0.14, 222), 'signal-ink': (0.50, 0.13, 245), 'signal-wash': (0.955, 0.03, 222),
  'lagoon-ink': (0.47, 0.085, 180), 'lagoon-mark': (0.62, 0.11, 178), 'lagoon-wash': (0.955, 0.03, 178),
  'ember-ink': (0.50, 0.14, 40), 'ember-mark': (0.66, 0.15, 42), 'ember-wash': (0.955, 0.022, 45),
  'saffron-ink': (0.48, 0.10, 75), 'saffron-mark': (0.80, 0.14, 82), 'saffron-wash': (0.965, 0.04, 88),
  'garnet-ink': (0.45, 0.17, 8), 'garnet-mark': (0.50, 0.19, 8), 'garnet-wash': (0.945, 0.026, 10),
  'lilac-ink': (0.48, 0.13, 300), 'lilac-mark': (0.66, 0.12, 300), 'lilac-wash': (0.955, 0.025, 300),
  'slate-mark': (0.55, 0.03, 255),
 },
 'dark': {
  'canvas': (0.165, 0.010, 255), 'well': (0.135, 0.010, 255), 'surface': (0.205, 0.012, 255), 'raised': (0.245, 0.012, 255),
  'ink': (0.955, 0.004, 85), 'ink-2': (0.78, 0.010, 255), 'ink-3': (0.66, 0.012, 255), 'hairline': (0.30, 0.012, 255),
  'signal-core': (0.84, 0.115, 218), 'signal-ink': (0.84, 0.115, 218), 'signal-wash': (0.27, 0.055, 235),
  'lagoon-ink': (0.80, 0.10, 178), 'lagoon-mark': (0.72, 0.11, 178), 'lagoon-wash': (0.27, 0.04, 185),
  'ember-ink': (0.80, 0.11, 45), 'ember-mark': (0.72, 0.14, 42), 'ember-wash': (0.27, 0.045, 40),
  'saffron-ink': (0.86, 0.12, 85), 'saffron-mark': (0.82, 0.14, 82), 'saffron-wash': (0.27, 0.04, 80),
  'garnet-ink': (0.76, 0.13, 10), 'garnet-mark': (0.62, 0.20, 8), 'garnet-wash': (0.27, 0.07, 10),
  'lilac-ink': (0.80, 0.10, 300), 'lilac-mark': (0.72, 0.12, 300), 'lilac-wash': (0.27, 0.05, 300),
  'slate-mark': (0.62, 0.03, 255),
 },
}

for name, t in THEMES.items():
    C = {k: col(*v) for k, v in t.items()}
    print(f'\n=== {name} ===')
    for k, v in t.items():
        g = '' if in_gamut(C[k]) else '  OUT-OF-GAMUT'
        print(f'{k:14s} oklch({v[0]:.3f} {v[1]:.3f} {v[2]:>5.1f})  {hexof(C[k])}{g}')
    print('-- text contrast (need >=4.5; ink-3 >=4.5 on canvas)')
    for fg in ['ink', 'ink-2', 'ink-3', 'signal-ink', 'lagoon-ink', 'ember-ink', 'saffron-ink', 'garnet-ink', 'lilac-ink']:
        bgs = ['canvas', 'surface', 'well']
        wash = fg.replace('-ink', '-wash')
        if wash in C and wash != fg:
            bgs.append(wash)
        print(f'{fg:12s} ' + '  '.join(f'{b}:{contrast(C[fg], C[b]):5.2f}' for b in bgs))
    print('-- non-text marks vs surface/canvas (need >=3.0)')
    for m in ['signal-core', 'lagoon-mark', 'ember-mark', 'saffron-mark', 'garnet-mark', 'lilac-mark', 'slate-mark', 'hairline']:
        print(f'{m:12s} surface:{contrast(C[m], C["surface"]):5.2f} canvas:{contrast(C[m], C["canvas"]):5.2f}')
    print('-- CVD pairwise deltaE_OK among marks (target >= 0.08 for adjacent categories; shapes/patterns still mandatory)')
    marks = ['signal-core', 'lagoon-mark', 'ember-mark', 'saffron-mark', 'garnet-mark', 'lilac-mark', 'slate-mark']
    worst = []
    for kind in ['normal', 'protan', 'deutan', 'tritan']:
        S = {m: sim(C[m], kind) for m in marks}
        pairs = sorted(((de_ok(S[a], S[b]), a, b) for a, b in itertools.combinations(marks, 2)))
        print(f'{kind:7s} worst: ' + ', '.join(f'{a.split("-")[0]}/{b.split("-")[0]}={d:.3f}' for d, a, b in pairs[:4]))
    print('-- key pairs under CVD: gain vs loss, warn vs loss, critical vs loss, signal vs gain')
    for a, b in [('lagoon-mark', 'ember-mark'), ('saffron-mark', 'ember-mark'), ('garnet-mark', 'ember-mark'), ('signal-core', 'lagoon-mark'), ('lilac-mark', 'signal-core')]:
        print(f'{a.split("-")[0]:8s} vs {b.split("-")[0]:8s} ' + '  '.join(f'{k}:{de_ok(sim(C[a], k), sim(C[b], k)):.3f}' for k in ['normal', 'protan', 'deutan', 'tritan']))

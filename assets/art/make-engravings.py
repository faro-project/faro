"""Make Faro's block-screen engravings from the Met's public-domain photographs.

For each work: find the printed plate inside the photographed sheet, crop it to
3:4 around a focal point, scale to 720x960, and tint it Faro amber on graphite
(the light of the print becomes amber, the ink stays dark).

    python3 assets/art/make-engravings.py SRC_DIR assets/art/engravings

SRC_DIR holds <object id>.jpg (the `met_object_id` in engravings/manifest.json),
each the first image of that object in the
Met's Open Access set: https://storage.googleapis.com/gcs-public-data--met/<id>/0.jpg
"""
import sys
from PIL import Image, ImageFilter

W, H = 720, 960
BG = (0x18, 0x18, 0x18)       # the web app's graphite --bg
AMBER = (0xF1, 0x9E, 0x4B)    # Faro amber

# id: (file name, focal x, focal y) as fractions of the plate. The focal point
# is what a 3:4 crop keeps in view when the plate has another shape.
WORKS = {
    "343129": ("durer-prodigal-son", 0.50, 0.50),
    "371741": ("rembrandt-return-of-the-prodigal-son", 0.55, 0.50),
    "336223": ("durer-knight-death-and-the-devil", 0.50, 0.50),
    "391963": ("rembrandt-david-in-prayer", 0.50, 0.62),
    "334627": ("rembrandt-saint-jerome-reading", 0.50, 0.50),
    "371743": ("rembrandt-peter-and-john-at-the-gate", 0.30, 0.50),
    "359805": ("rembrandt-blindness-of-tobit", 0.50, 0.50),
    "370643": ("rembrandt-joseph-telling-his-dreams", 0.50, 0.50),
    "343139": ("rembrandt-abraham-and-isaac", 0.50, 0.50),
    "373047": ("rembrandt-triumph-of-mordecai", 0.45, 0.50),
    "391244": ("durer-saint-paul", 0.50, 0.40),
    "359916": ("durer-saint-anthony-reading", 0.72, 0.50),
    "336229": ("durer-saint-jerome-in-his-study", 0.50, 0.50),
    "391998": ("rembrandt-christ-at-emmaus", 0.50, 0.50),
    "371732": ("rembrandt-hundred-guilder-print", 0.40, 0.50),
    "354631": ("rembrandt-three-crosses", 0.52, 0.50),
    "391120": ("durer-nativity", 0.50, 0.60),
    "370641": ("rembrandt-angel-appearing-to-the-shepherds", 0.42, 0.50),
    "371733": ("rembrandt-christ-preaching", 0.48, 0.50),
    "369805": ("rembrandt-raising-of-lazarus", 0.50, 0.50),
    "392062": ("rembrandt-agony-in-the-garden", 0.50, 0.50),
    "392065": ("rembrandt-christ-and-the-woman-of-samaria", 0.33, 0.50),
    "391166": ("durer-resurrection", 0.50, 0.42),
    "373081": ("rembrandt-abrahams-sacrifice", 0.50, 0.50),
}


def plate_box(gray):
    """The printed plate: the box around everything clearly darker than the paper."""
    small = gray.resize((gray.width // 8, gray.height // 8)).filter(ImageFilter.GaussianBlur(3))
    hist = small.histogram()
    # The paper is the brightest large population: take the 97th percentile.
    total, acc, paper = sum(hist), 0, 255
    for v in range(255, -1, -1):
        acc += hist[v]
        if acc > total * 0.03:
            paper = v
            break
    mask = small.point(lambda v: 255 if v < paper - 38 else 0)
    # Rows and columns that are mostly ink-toned belong to the plate.
    px = mask.load()
    cols = [sum(1 for y in range(mask.height) if px[x, y]) / mask.height for x in range(mask.width)]
    rows = [sum(1 for x in range(mask.width) if px[x, y]) / mask.width for y in range(mask.height)]
    def span(v):
        idx = [i for i, f in enumerate(v) if f > 0.25]
        return idx[0], idx[-1] + 1
    (x0, x1), (y0, y1) = span(cols), span(rows)
    inset = 2
    return ((x0 + inset) * 8, (y0 + inset) * 8, (x1 - inset) * 8, (y1 - inset) * 8)


def crop_3_4(im, fx, fy):
    w, h = im.size
    if w / h > W / H:
        cw, ch = round(h * W / H), h
    else:
        cw, ch = w, round(w * H / W)
    x = min(max(round(fx * w - cw / 2), 0), w - cw)
    y = min(max(round(fy * h - ch / 2), 0), h - ch)
    return im.crop((x, y, x + cw, y + ch))


def tint(gray):
    # Stretch the print's tones: its darkest ink to 0, its paper to 1.
    hist = gray.histogram()
    total = sum(hist)
    def pct(p):
        acc = 0
        for v in range(256):
            acc += hist[v]
            if acc >= total * p:
                return v
        return 255
    lo, hi = pct(0.02), pct(0.97)
    lut = [max(0.0, min(1.0, (v - lo) / max(1, hi - lo))) for v in range(256)]
    chans = [gray.point([round(BG[c] + (AMBER[c] - BG[c]) * t) for t in lut]) for c in range(3)]
    return Image.merge("RGB", chans)


def main(src, out):
    for oid, (name, fx, fy) in WORKS.items():
        gray = Image.open(f"{src}/{oid}.jpg").convert("L")
        plate = gray.crop(plate_box(gray))
        im = crop_3_4(plate, fx, fy).resize((W, H), Image.LANCZOS)
        tint(im).save(f"{out}/{name}.jpg", "JPEG", quality=80, optimize=True, subsampling="4:2:0")
        print(oid, name, plate.size)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

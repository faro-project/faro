"""Make Faro's bundled Bible texts from pinned public-domain sources.

    python3 assets/scripture/make-scripture.py SRC_DIR assets/scripture

SRC_DIR holds the four files named in SOURCES, downloaded from the URLs in
assets/scripture/README.md. It refuses a file whose SHA-256 is not
the one pinned here. It writes, for each translation, one JSON file per book
(`<ID>/<BOOK>.json`: a list of chapters, each a list of verse texts, where
"" is a verse this translation doesn't have) and `index.json`.

Only the words of the verses are kept: no headings, footnotes, cross
references or Strong's numbers.
"""
import hashlib, json, os, re, sys

# USFM book code, name. The 66 books every translation here has, then the
# seven the Douay-Rheims and the World English Bible also carry.
BOOKS = [
    ("GEN", "Genesis"), ("EXO", "Exodus"), ("LEV", "Leviticus"), ("NUM", "Numbers"),
    ("DEU", "Deuteronomy"), ("JOS", "Joshua"), ("JDG", "Judges"), ("RUT", "Ruth"),
    ("1SA", "1 Samuel"), ("2SA", "2 Samuel"), ("1KI", "1 Kings"), ("2KI", "2 Kings"),
    ("1CH", "1 Chronicles"), ("2CH", "2 Chronicles"), ("EZR", "Ezra"), ("NEH", "Nehemiah"),
    ("EST", "Esther"), ("JOB", "Job"), ("PSA", "Psalms"), ("PRO", "Proverbs"),
    ("ECC", "Ecclesiastes"), ("SNG", "Song of Solomon"), ("ISA", "Isaiah"), ("JER", "Jeremiah"),
    ("LAM", "Lamentations"), ("EZK", "Ezekiel"), ("DAN", "Daniel"), ("HOS", "Hosea"),
    ("JOL", "Joel"), ("AMO", "Amos"), ("OBA", "Obadiah"), ("JON", "Jonah"), ("MIC", "Micah"),
    ("NAM", "Nahum"), ("HAB", "Habakkuk"), ("ZEP", "Zephaniah"), ("HAG", "Haggai"),
    ("ZEC", "Zechariah"), ("MAL", "Malachi"),
    ("MAT", "Matthew"), ("MRK", "Mark"), ("LUK", "Luke"), ("JHN", "John"), ("ACT", "Acts"),
    ("ROM", "Romans"), ("1CO", "1 Corinthians"), ("2CO", "2 Corinthians"), ("GAL", "Galatians"),
    ("EPH", "Ephesians"), ("PHP", "Philippians"), ("COL", "Colossians"),
    ("1TH", "1 Thessalonians"), ("2TH", "2 Thessalonians"), ("1TI", "1 Timothy"),
    ("2TI", "2 Timothy"), ("TIT", "Titus"), ("PHM", "Philemon"), ("HEB", "Hebrews"),
    ("JAS", "James"), ("1PE", "1 Peter"), ("2PE", "2 Peter"), ("1JN", "1 John"),
    ("2JN", "2 John"), ("3JN", "3 John"), ("JUD", "Jude"), ("REV", "Revelation"),
    ("TOB", "Tobit"), ("JDT", "Judith"), ("WIS", "Wisdom"), ("SIR", "Sirach"),
    ("BAR", "Baruch"), ("1MA", "1 Maccabees"), ("2MA", "2 Maccabees"),
]
CODES = [c for c, _ in BOOKS]

# The names the scrollmapper files use, where they differ from ours.
SCROLLMAPPER_NAMES = {"Revelation of John": "Revelation"}
ROMAN = {"I ": "1 ", "II ": "2 ", "III ": "3 "}

SOURCES = {
    "BSB": ("BSB.json", "scrollmapper"),
    "KJV": ("KJV.json", "scrollmapper"),
    "DRC": ("DRC.json", "scrollmapper"),
    "WEB": ("eng-web.usfx.xml", "usfx"),
}
# name, what the index says about it
ABOUT = {
    "BSB": ("Berean Standard Bible", "Public domain (dedicated by its publisher, 30 April 2023)."),
    "WEB": ("World English Bible", "Public domain."),
    "KJV": ("King James Version", "Public domain (1769 text). In the United Kingdom, printing it is a right of the Crown."),
    "DRC": ("Douay-Rheims Bible, Challoner revision", "Public domain (1749–1752 text)."),
}
ORDER = ["BSB", "WEB", "KJV", "DRC"]
PINS = {
    "BSB.json": "cec3c644088a8ef4a50cf1e2de035f79d8825f394625d116bb7ee7e1d57739c9",
    "KJV.json": "f0b09dc49dfb97bb84f03aae1fbf026485048c3cab31a7a41017e2d86ac1d11c",
    "DRC.json": "7575ae63082a69d22e6781e036dd829e3779c169e203c3c38b69e2444ac59d42",
    "eng-web.usfx.xml": "5ffa2626f170a109a4a96afc90775c06f0821cb4ba81ed34e63663e085708d68",
}


def clean(text):
    # Not words: the World English Bible's mark for a plural "you" (⌃) in some
    # books, and rules made of underscores.
    text = re.sub(r"_+", " ", text.replace("\u2303", ""))
    return re.sub(r"\s+", " ", text).strip()


def from_scrollmapper(path):
    doc = json.load(open(path, encoding="utf-8"))
    by_name = {name: code for code, name in BOOKS}
    out = {}
    for book in doc["books"]:
        name = SCROLLMAPPER_NAMES.get(book["name"], book["name"])
        for roman, digit in ROMAN.items():
            if name.startswith(roman):
                name = digit + name[len(roman):]
        code = by_name.get(name)
        if code is None:
            continue  # outside the list above (the appendix of the Douay-Rheims)
        chapters = []
        for i, ch in enumerate(book["chapters"]):
            assert ch["chapter"] == i + 1, (path, name, i)
            verses = []
            for j, v in enumerate(ch["verses"]):
                assert v["verse"] == j + 1, (path, name, i, j)
                verses.append(clean(v["text"]))
            while verses and not verses[-1]:
                verses.pop()
            chapters.append(verses)
        while chapters and not chapters[-1]:
            chapters.pop()
        out[code] = chapters
    return out


TOKEN = re.compile(r"<(/?)([A-Za-z0-9]+)((?:\s+[^<>]*?)?)(/?)>|([^<]+)", re.S)
# Elements whose content is not the verse's words.
SKIP = {"f", "x", "fe", "vp", "s", "d", "h", "id", "ide", "toc", "cl", "cp", "rem", "ms", "mr", "sr", "r", "sp"}
ENTITIES = {"&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'"}


def from_usfx(path):
    xml = open(path, encoding="utf-8").read()
    out, book, chapter, verse = {}, None, None, None
    skip_depth, buf = 0, []

    def close_verse():
        nonlocal verse, buf
        if book is not None and verse is not None:
            text = "".join(buf)
            for ent, ch in ENTITIES.items():
                text = text.replace(ent, ch)
            verses = out[book][chapter - 1]
            while len(verses) < verse:
                verses.append("")
            verses[verse - 1] = clean(verses[verse - 1] + " " + text)
        verse, buf = None, []

    for m in TOKEN.finditer(xml):
        closing, tag, attrs, selfclose, text = m.groups()
        if text is not None:
            if verse is not None and skip_depth == 0:
                buf.append(text)
            continue
        if tag == "book":
            close_verse()
            if closing:
                book = None
            else:
                code = re.search(r'id="([^"]+)"', attrs).group(1)
                book = code if code in CODES else None
                if book:
                    out[book] = []
            chapter = None
            continue
        if book is None:
            continue
        if tag in SKIP:
            if selfclose:
                continue
            skip_depth += -1 if closing else 1
            continue
        if skip_depth:
            continue
        if tag == "c" and not closing:
            close_verse()
            chapter = int(re.search(r'id="(\d+)"', attrs).group(1))
            assert chapter == len(out[book]) + 1, (book, chapter)
            out[book].append([])
        elif tag == "v" and not closing:
            close_verse()
            # "5" or a bridge such as "17-18": the words go to the first.
            verse = int(re.match(r"\d+", re.search(r'id="([^"]+)"', attrs).group(1)).group(0))
        elif tag == "ve":
            close_verse()
        elif tag in ("p", "q", "b", "qs") and verse is not None:
            buf.append(" ")
    return out


def main(src, dst):
    index = {"books": [{"code": c, "name": n} for c, n in BOOKS], "translations": []}
    for tid in ORDER:
        fname, kind = SOURCES[tid]
        raw = open(os.path.join(src, fname), "rb").read()
        digest = hashlib.sha256(raw).hexdigest()
        if PINS.get(fname) != digest:
            sys.exit(f"{fname}: SHA-256 {digest} is not the pinned one")
        books = (from_scrollmapper if kind == "scrollmapper" else from_usfx)(os.path.join(src, fname))
        os.makedirs(os.path.join(dst, tid), exist_ok=True)
        listed = {}
        for code in CODES:
            if code not in books:
                continue
            chapters = books[code]
            with open(os.path.join(dst, tid, code + ".json"), "w", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(chapters, ensure_ascii=False, separators=(",", ":")) + "\n")
            listed[code] = len(chapters)
        name, licence = ABOUT[tid]
        index["translations"].append({"id": tid, "name": name, "licence": licence, "chapters": listed})
        print(tid, len(listed), "books", sum(len(c) for b in books.values() for c in b), "verses")
    with open(os.path.join(dst, "index.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(index, ensure_ascii=False, indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

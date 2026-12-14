# Scripture

Four public-domain English translations of the Bible. A member who chooses a passage for their block screen (docs/BLOCKING.md §9.1) types a reference, and the web app fills in the words from here. Nothing here is shown unless the instance offers it and the member turned it on. The web app serves these files itself and loads one book at a time; nothing is fetched from anywhere else.

| Id | Translation | Books | Source |
|---|---|---|---|
| `BSB` | Berean Standard Bible | 66 | `BSB.json`, scrollmapper/bible_databases |
| `WEB` | World English Bible | 73 | `eng-web.usfx.xml`, seven1m/open-bibles |
| `KJV` | King James Version (1769 text) | 66 | `KJV.json`, scrollmapper/bible_databases |
| `DRC` | Douay-Rheims Bible, Challoner revision | 73 | `DRC.json`, scrollmapper/bible_databases |

## Files

- `index.json`: the books (USFM code and name) and, for each translation, its name, a licence note and how many chapters each of its books has.
- `<ID>/<BOOK>.json`: one book, as a list of chapters, each a list of verse texts. `""` is a verse that translation doesn't have, such as Acts 8:37 in the Berean Standard Bible.

- `daily.json`: the passages Home shows, one a day, when the instance offers that and a person turned it on (docs/DEVELOPMENT.md, "The daily passage on Home"). It holds references, not words: the words come from the book files. It is written by hand, not by `make-scripture.py`.

Only the words of the verses are kept: no headings, footnotes, cross references or Strong's numbers. A psalm's title (“A Psalm of David.”) and the Hebrew letters over the parts of Psalm 119 are headings too. The Berean and King James sources run them into the verse that follows, so `make-scripture.py` takes them off by rule and checks that exactly the titled psalms lost one. The Douay-Rheims counts a title as verse 1 or the start of it, as the Vulgate does, so there it stays.

## What to know about each

- **Numbering is each translation's own.** The Douay-Rheims numbers the Psalms as the Vulgate does, so its Psalm 22 is the Psalm 23 of the other three, and its Esther and Daniel are longer. The web app shows the words before a member saves them.
- **The seven extra books** (Tobit, Judith, Wisdom, Sirach, Baruch, 1 and 2 Maccabees) are in the Douay-Rheims and the World English Bible only. The Douay-Rheims appendix (the Prayer of Manasses, 3 and 4 Esdras) and the World English Bible's other books outside the 73 are left out.
- **The World English Bible** writes the divine name as "Yahweh". Its name is a trademark: an edited text must not be called the World English Bible. The text here is unedited apart from what "Files" says is left out.
- **The King James Version** is in the public domain almost everywhere. In the United Kingdom the right to print it belongs to the Crown. Faro ships it as software to be read on a screen; an operator in the United Kingdom who wants to be sure can ask.
- **The Berean Standard Bible** was dedicated to the public domain by its publisher on 30 April 2023.

## Where they come from, and making them again

The sources are pinned by commit, and `make-scripture.py` refuses a file whose SHA-256 isn't the one it lists.

```sh
mkdir src && cd src
curl -O https://raw.githubusercontent.com/scrollmapper/bible_databases/59b18c5af5845728c275d5b7178ad0d024172b1f/formats/json/BSB.json
curl -O https://raw.githubusercontent.com/scrollmapper/bible_databases/59b18c5af5845728c275d5b7178ad0d024172b1f/formats/json/KJV.json
curl -O https://raw.githubusercontent.com/scrollmapper/bible_databases/59b18c5af5845728c275d5b7178ad0d024172b1f/formats/json/DRC.json
curl -O https://raw.githubusercontent.com/seven1m/open-bibles/3c3298f0e12b14f279c3080851e07745d8403d0a/eng-web.usfx.xml
cd .. && python3 assets/scripture/make-scripture.py src assets/scripture
```

Both repositories publish the texts as public-domain works; scrollmapper/bible_databases is itself under the MIT licence, which covers its tooling and formats.

To add a translation: it must be in the public domain or under a licence ARCHITECTURE.md §11 allows, with a source that can be pinned. Add it to `SOURCES`, `ABOUT`, `ORDER` and `PINS` in the script, and to the table above and the web app's licences page.

# Art

Pictures a member can choose to see on their block screen, beside the passage they chose (docs/BLOCKING.md §9.1). Nothing here is shown unless the instance offers it and the member turned it on.

## Engravings

`engravings/` holds twenty-four engravings and etchings by Albrecht Dürer and Rembrandt van Rijn, each 720 × 960 pixels. `engravings/manifest.json` lists them: title, artist, date, medium, collection, accession number, the museum's page, alt text, and whether the work depicts Christ.

| Without depictions of Christ | Depicting Christ |
|---|---|
| Dürer, *The Prodigal Son*, about 1496 | Dürer, *Saint Jerome in His Study*, 1514 |
| Rembrandt, *The Return of the Prodigal Son*, 1636 | Rembrandt, *Christ at Emmaus: The Larger Plate*, 1654 |
| Dürer, *Knight, Death, and the Devil*, 1513 | Rembrandt, *The Hundred Guilder Print*, 1648 |
| Rembrandt, *David in Prayer*, 1652 | Rembrandt, *The Three Crosses*, 1653 |
| Rembrandt, *St. Jerome Reading*, 1634 | Dürer, *The Nativity*, 1504 |
| Rembrandt, *Peter and John Healing the Cripple at the Gate of the Temple*, 1659 | Rembrandt, *The Angel Appearing to the Shepherds*, 1634 |
| Rembrandt, *The Blindness of Tobit*, 1651 | Rembrandt, *Christ Preaching (La Petite Tombe)*, about 1657 |
| Rembrandt, *Joseph Telling His Dreams*, 1638 | Rembrandt, *The Raising of Lazarus: The Larger Plate*, about 1632 |
| Rembrandt, *Abraham and Isaac*, 1645 | Rembrandt, *The Agony in the Garden*, about 1652 |
| Rembrandt, *The Triumph of Mordecai*, about 1641 | Rembrandt, *Christ and the Woman of Samaria: An Arched Print*, 1658 |
| Dürer, *Saint Paul*, 1514 | Dürer, *The Resurrection*, 1512 |
| Dürer, *Saint Anthony Reading*, 1519 | Rembrandt, *Abraham’s Sacrifice*, 1655 |

### "Depicts Christ"

A member can choose the engravings without depictions of Christ, as some Reformed traditions ask. `depicts_christ` is read strictly, so that the smaller set is safe for them: it is true for any image of Christ, of God the Father or of the Holy Spirit, however small. That is why *Saint Jerome in His Study* (a crucifix on the desk) and *The Angel Appearing to the Shepherds* (a dove in the light) are marked, and *Abraham’s Sacrifice* too: its angel is the angel of the LORD, whom many read as the Lord himself. The angel who holds up Christ in *The Agony in the Garden* is not the reason that one is marked; Christ is. A plain cross with no figure on it, as on the staff in *Saint Anthony Reading*, is not a depiction. `depicts_note` says what was found. The father in *The Return of the Prodigal Son* is a figure in a parable and is not marked.

Look at the whole plate, enlarged, before adding a work to the smaller set. When unsure, mark it.

### Where they come from

Every picture is a photograph from [The Metropolitan Museum of Art's Open Access programme](https://www.metmuseum.org/hubs/open-access), of a work in the public domain, which the museum releases under Creative Commons Zero (CC0 1.0). The pictures here are cropped and tinted, and are released under CC0 as well. The web app's licences page credits each work, as a courtesy: CC0 doesn't require it.

### How they are made

`make-engravings.py` (Python 3 with Pillow) finds the printed plate in the museum's photograph, crops it to 3:4 around a focal point, scales it and tints it: the paper becomes Faro amber and the ink stays graphite, so that the light in the print is the light on the screen. The pictures are opaque and made for a dark plate, in a light theme too.

```sh
mkdir src
curl -o src/336229.jpg https://storage.googleapis.com/gcs-public-data--met/336229/0.jpg   # one per met_object_id
python3 assets/art/make-engravings.py src assets/art/engravings
```

To add a work: add it to `WORKS` in the script and to `manifest.json`, with alt text that says what is in the picture, and check the two agree (`cargo test -p faro-art`).

## Which one is shown

One picture a day, the same on all of a member's devices: the day number (days since 1 January 1970, UTC) modulo the number of pictures in the chosen set, in manifest order. Adding a work changes the count, so until all of a member's devices run the same version of Faro, two of them can show different pictures on a day.

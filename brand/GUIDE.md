# CooperPear brand guide

![CooperPear logo](logo/logo.svg)

## Logo

| File in `logo/` | Use |
| --- | --- |
| `logo.svg` | Light backgrounds |
| `logo-on-dark.svg` | Dark backgrounds |
| `logo-one-colour.svg`, `logo-one-colour-white.svg` | Single-colour print and stamps |
| `icon.svg`, `icon-on-dark.svg`, `icon-one-colour.svg` | Where the name already appears nearby |
| `icon-16.svg` | 32 pixels and smaller. Drawn separately so the face still reads |

- Clear space: a quarter of the icon's height on every side.
- Smallest full logo: 24 pixels high.
- The SVGs are drawn in code. `logo/build.py` writes them. The PNG icons are exports.

## Colours

| Name | Hex | Use |
| --- | --- | --- |
| Ink | `#14213A` | Text, objects, dark backgrounds |
| Frost | `#E4EDF3` | Main light background |
| Pear | `#C7D23C` | Cooper, main button, highlights |
| Russet | `#8A4B22` | Cooper's base, small accents |
| Stop | `#B3301C` | Blocked commands and errors only |
| White | `#FFFFFF` | Raised surfaces on frost |

The logo also uses `#A3AD2E` for shade and `#B8703C` for the stem. Contrast ratios are in [BRIEF.md](BRIEF.md).

## Typefaces

- Headings: Bricolage Grotesque, weight 700
- Text: Atkinson Hyperlegible Next, 400 and 700
- Commands and code: Atkinson Hyperlegible Mono, 400

All use the SIL Open Font License 1.1.

## Cooper

Check new artwork against `art/cooper.webp` and the three `art/sheet-*.webp` files.

- Three fingers and a thumb. Two arms, two legs.
- Heavy eyelids, small mouth, one eyebrow doing the work.
- Curved, cut brown stem. No leaf.
- Rough brown skin over the base, with freckles above it.
- Laced ink boots with russet soles.
- Cooper's key has a pear bow, a russet collar and an ink shaft.

The brown pear is the guard. Use the two together only to explain the gateway and the guard.

## Artwork

| File in `art/` | Use |
| --- | --- |
| `scene-home.webp` | The left side is empty for a headline |
| `scene-yard.webp`, `scene-yard-close.webp` | Top of the home page, and a closer crop for phones |
| `people-*.webp` | Home page, who it's for |
| `scene-night.webp` | End of the home page. The only scene on Ink |
| `scene-pair.webp` | How it works |
| `scene-blocked.webp` | Security page |
| `scene-lost.webp` | 404 page |
| `objects.webp` | Style reference for anything Cooper holds |

The backgrounds are exactly Frost, or Ink for the night scene, so scenes blend into the page. `social/share.png` is the sharing image, 1200 by 630. Its source is `social/share.html`.

The artwork was generated with AI in Higgsfield. The logo was not.

## Do

- Put scenes on Frost, except the night scene.
- Keep Cooper calm, even when something is on fire.
- Resize artwork for the page. Serve AVIF or WebP.

## Do not

- Redraw, stretch, tilt or recolour the logo.
- Use pear for text or thin lines on a light background.
- Put white text on pear.
- Add a leaf, a bite, a hat or a big smile.
- Put text inside generated artwork.
- Use Stop red as decoration.

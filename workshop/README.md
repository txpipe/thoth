# Workshop deck

Slides for the Thoth talk, built with [Marp](https://marp.app/) from `speech.md`.

| File            | What it is                                                                          |
| --------------- | ----------------------------------------------------------------------------------- |
| `speech.md`     | The spoken script — source of truth. Don't edit it when tweaking slides.            |
| `slides.md`     | The deck source: one slide per `---`, speaker notes as HTML comments at the end of each slide. Edit this to change slides. |
| `theme.css`     | The Marp theme (`thoth`) the deck references.                                       |
| `assets/`       | Local assets (Thoth logo). No external images or fonts.                             |
| `slides.html`   | Generated output — don't edit by hand.                                              |

## Rebuild after editing

```sh
npx @marp-team/marp-cli@latest --theme-set workshop/theme.css --allow-local-files --html workshop/slides.md -o workshop/slides.html
```

## Presenting

Open `slides.html` in a browser.

- **P** — toggle presenter view (current slide, next slide, speaker notes, timer)

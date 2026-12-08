# EcoTrace AI — Brand Identity & Website Prototype (LIME × BLACK EDITION)

An isolated brand identity and frontend prototype for **EcoTrace AI**, built on the existing website's zero-build stack (HTML5, CSS3, vanilla JavaScript).

> **Isolation notice:** This prototype lives strictly in `website-prototype/` inside `EcoTrace-AI`. It does **not** modify or deploy the production website (`https://ecotrace-website-2oei.onrender.com/`), nor does it alter the EcoTrace Python SDK or FastAPI backend.

## Official Brand System

- **Primary Colours:**
  - **LIME:** `#C6FF33`
  - **BLACK:** `#000000`
  - **WHITE (supporting readability on dark surfaces):** `#FFFFFF`
- **Target Colour Balance:** ~55% Lime / ~40% Black / ~5% White & hairline structural rules.
- **Typography:**
  - **Display (Wordmark, Hero, Section Headlines, Brand Statements):** `Moldie` (when licensed font files are supplied), falling back cleanly to `Inter` without mislabeling any fallback font as Moldie.
  - **Body / UI:** `Inter`
  - **Technical / Telemetry / Code:** `JetBrains Mono`

## Moldie Font Setup

No licensed `Moldie` font file is included in this repository. Once you supply the licensed files (`Moldie.woff2`, `Moldie.woff`, or `Moldie.otf`):

1. Place the files inside `assets/fonts/`.
2. Uncomment the `@font-face` block at the top of `css/style.css`.

## Structure

```text
website-prototype/
├── index.html
├── README.md
├── assets/
│   ├── brand/
│   │   └── ecotrace-mark.svg
│   └── fonts/
│       └── README.md
├── css/
│   ├── style.css
│   └── responsive.css
└── js/
    └── main.js
```

## Run Locally

From inside `website-prototype/`:

```bash
python3 -m http.server 5505
```

Then open [http://localhost:5505](http://localhost:5505) in your browser.

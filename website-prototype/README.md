# ADOMO Cloud — Intelligence Loom Website Prototype

Isolated frontend prototype for the **ADOMO Cloud Intelligence Loom** landing page, built on the repository's zero-build HTML5 / CSS3 / vanilla JavaScript stack.

> **Isolation notice:** Lives strictly in `website-prototype/` on branch `feat/adomo-intelligence-loom`. Does not alter `ecotrace/dashboard/static/saas.html`, FastAPI backend logic, database schemas, or Render deployment config.

## Visual & Interactive Architecture

- **Palette:** Obsidian cosmic void (`#030504`) + secondary `#111811` + electric lime `#C7FF4A`.
- **Rendering:** Three.js (`0.170.0` ES module via `modulepreload` + dynamic ESM import) with custom GLSL shaders + GSAP ScrollTrigger (`3.12.5`) loaded via jsDelivr with SRI (`sha384`) hashes, plus an automatic self-contained Canvas2D fallback when offline, blocked, or without WebGL.
- **Interwoven Intelligence Core (Option D):** Counter-rotating multi-ring toroidal weave and pulsing energy nexus.
- **Interactions:** Smooth pointer-reactive filament bending, node illumination, fast-pointer spark trails, click-triggered energy ripples, 0–5.5s non-blocking opening sequence, and scroll transition into structured data lanes.
- **Accessibility & Performance:** Respects `prefers-reduced-motion`, adapts DPR/density for mobile, pauses when tab hidden, zero audio, keyboard accessible, and clearly labels illustrative sample telemetry.

## Local Preview

```bash
cd website-prototype
python3 -m http.server 5505
```

Open `http://localhost:5505`.

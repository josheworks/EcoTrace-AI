(() => {
  "use strict";

  document.documentElement.classList.add("js-ready");

  const prefersReducedMotion =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // =========================================================================
  // 1. FLOATING HEADER & MOBILE DRAWER
  // =========================================================================
  const headerEl = document.querySelector(".site-header");
  const menuToggle = document.querySelector(".menu-toggle");
  const navLinks = document.querySelector(".nav-links");

  const syncHeaderScroll = () => {
    if (!headerEl) return;
    headerEl.classList.toggle("is-scrolled", window.scrollY > 24);
  };
  window.addEventListener("scroll", syncHeaderScroll, { passive: true });
  syncHeaderScroll();

  const closeMenu = () => {
    if (!menuToggle || !navLinks) return;
    navLinks.classList.remove("is-open");
    menuToggle.setAttribute("aria-expanded", "false");
  };

  if (menuToggle && navLinks) {
    menuToggle.addEventListener("click", () => {
      const open = navLinks.classList.toggle("is-open");
      menuToggle.setAttribute("aria-expanded", String(open));
    });
    navLinks.querySelectorAll("a").forEach((a) => a.addEventListener("click", closeMenu));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && navLinks.classList.contains("is-open")) {
        closeMenu();
        menuToggle.focus();
      }
    });
  }

  // =========================================================================
  // 2. SCROLL REVEAL (NON-BLOCKING)
  // =========================================================================
  const revealNodes = document.querySelectorAll("[data-reveal]");
  const revealVisibleNodes = () => {
    const vh = Math.max(1, window.innerHeight);
    revealNodes.forEach((n) => {
      if (n.classList.contains("is-visible")) return;
      if (typeof n.getBoundingClientRect === "function") {
        const rect = n.getBoundingClientRect();
        if (rect.top <= vh * 0.96) n.classList.add("is-visible");
      }
    });
  };

  if (prefersReducedMotion || !("IntersectionObserver" in window)) {
    revealNodes.forEach((n) => n.classList.add("is-visible"));
  } else {
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.05, rootMargin: "0px 0px -16px 0px" }
    );
    revealNodes.forEach((n) => obs.observe(n));
  }

  // =========================================================================
  // 3. INTELLIGENCE LOOM ENGINE (Three.js GLSL + Self-Contained Canvas2D Fallback)
  // =========================================================================
  let canvas = document.getElementById("loom-canvas");
  const modeLabelEl = document.getElementById("loom-mode-label");
  const engineLabelEl = document.getElementById("loom-engine-label");
  const THREE_MODULE_URL = "https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.min.js";

  const clamp01 = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);
  const smoothstep = (e0, e1, x) => {
    const t = clamp01((x - e0) / (e1 - e0));
    return t * t * (3 - 2 * t);
  };

  // Shared interactive state
  const loomState = {
    scrollProgress: 0,
    structureWeight: 0,
    pointerNDC: { x: 0.15, y: 0.05 },
    pointerSmooth: { x: 0.15, y: 0.05 },
    pointerVel: 0,
    lastPointer: { x: 0.15, y: 0.05 },
    rippleOrigin: { x: 0, y: 0, z: 0 },
    rippleStart: -100,
    openElapsed: prefersReducedMotion ? 10 : 0,
    isMobile: window.innerWidth < 768,
    qualityScale: 1,
  };

  const applyScrollProgress = (progress) => {
    const p = clamp01(progress);
    loomState.scrollProgress = p;
    loomState.structureWeight = smoothstep(0.1, 0.55, p);
    if (modeLabelEl) {
      modeLabelEl.textContent =
        loomState.structureWeight > 0.5 ? "STRUCTURED DATA PATHS" : "COSMIC WEAVE";
    }
  };

  const updateScrollState = () => {
    const maxScroll = Math.max(1, (document.documentElement.scrollHeight || 0) - window.innerHeight);
    applyScrollProgress(window.scrollY / maxScroll);
    revealVisibleNodes();
  };

  window.addEventListener("scroll", updateScrollState, { passive: true });
  updateScrollState();

  if (window.gsap && window.ScrollTrigger && !prefersReducedMotion) {
    window.gsap.registerPlugin(window.ScrollTrigger);
    window.ScrollTrigger.create({
      trigger: document.body,
      start: "top top",
      end: "bottom bottom",
      scrub: true,
      onUpdate: (self) => applyScrollProgress(self.progress),
    });
  }

  window.addEventListener(
    "pointermove",
    (e) => {
      const nx = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
      const ny = -(e.clientY / Math.max(1, window.innerHeight)) * 2 + 1;
      const dx = nx - loomState.lastPointer.x;
      const dy = ny - loomState.lastPointer.y;
      loomState.pointerVel = Math.min(2.5, Math.hypot(dx, dy) * 18);
      loomState.lastPointer.x = nx;
      loomState.lastPointer.y = ny;
      loomState.pointerNDC.x = nx;
      loomState.pointerNDC.y = ny;
    },
    { passive: true }
  );

  window.addEventListener(
    "pointerdown",
    (e) => {
      if (prefersReducedMotion) return;
      const nx = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
      const ny = -(e.clientY / Math.max(1, window.innerHeight)) * 2 + 1;
      loomState.rippleOrigin = { x: nx * 13, y: ny * 8, z: 0 };
      loomState.rippleStart = performance.now() * 0.001;
    },
    { passive: true }
  );

  async function loadThreeModule() {
    if (window.THREE) return window.THREE;
    try {
      const mod = await import(THREE_MODULE_URL);
      if (mod && typeof mod.WebGLRenderer === "function") return mod;
    } catch {
      return null;
    }
    return null;
  }

  async function initThreeLoom() {
    if (!canvas) return false;
    const THREE = await loadThreeModule();
    if (!THREE) return false;

    let renderer;
    let scene;
    let camera;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        antialias: !loomState.isMobile,
        alpha: false,
        powerPreference: "high-performance",
      });
      renderer.setClearColor(0x030504, 1);
    } catch {
      return false;
    }

    const gl = renderer.getContext();
    if (!gl || gl.isContextLost()) {
      renderer.dispose();
      return false;
    }

    let rafId = 0;
    let contextLost = false;
    let setSize = null;
    const onResize = () => {
      if (setSize) setSize();
    };
    const onContextLost = (e) => {
      e.preventDefault();
      contextLost = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", onResize);
      initCanvasFallbackLoom();
    };
    canvas.addEventListener("webglcontextlost", onContextLost, { once: true });

    try {
      scene = new THREE.Scene();
      scene.fog = new THREE.FogExp2(0x030504, 0.022);

      camera = new THREE.PerspectiveCamera(
        54,
        window.innerWidth / Math.max(1, window.innerHeight),
        0.1,
        140
      );
      camera.position.set(-1.6, 0.3, 21);

      setSize = () => {
        const w = window.innerWidth;
        const h = Math.max(1, window.innerHeight);
        loomState.isMobile = w < 768;
        const dprCap = loomState.isMobile ? 1.5 : 2.0;
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, dprCap) * loomState.qualityScale);
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
      };
      setSize();
      window.addEventListener("resize", onResize, { passive: true });

    // Shared GLSL uniforms
    const uniforms = {
      uTime: { value: 0 },
      uAwaken: { value: prefersReducedMotion ? 1 : 0 },
      uFilament: { value: prefersReducedMotion ? 1 : 0 },
      uExpand: { value: prefersReducedMotion ? 1 : 0 },
      uStructure: { value: 0 },
      uPointer: { value: new THREE.Vector3(2.5, 0.5, 0) },
      uPointerVel: { value: 0 },
      uRippleOrigin: { value: new THREE.Vector3(0, 0, 0) },
      uRippleAge: { value: 99 },
      uCorePulse: { value: 0 },
    };

    // A. Option D: Interwoven Intelligence Core
    const coreGroup = new THREE.Group();
    coreGroup.position.set(3.2, 0.2, -0.8);
    scene.add(coreGroup);

    const coreVertexShader = `
      uniform float uTime;
      uniform float uAwaken;
      uniform float uCorePulse;
      varying vec2 vUv;
      varying float vPulse;
      void main() {
        vUv = uv;
        vec3 pos = position;
        float wave = sin(uv.x * 18.84955 + uTime * 1.1) * 0.06;
        pos += normal * wave * (0.6 + uCorePulse * 0.8);
        vPulse = 0.5 + 0.5 * sin(uv.x * 12.566 - uTime * 1.9);
        gl_Position = projectionMatrix * modelViewMatrix * vec4(pos * (0.4 + 0.6 * uAwaken), 1.0);
      }
    `;
    const coreFragmentShader = `
      uniform float uAwaken;
      uniform float uCorePulse;
      varying vec2 vUv;
      varying float vPulse;
      void main() {
        vec3 lime = vec3(0.7804, 1.0, 0.2902);
        vec3 bright = vec3(0.95, 1.0, 0.76);
        float beam = smoothstep(0.45, 1.0, vPulse);
        vec3 col = mix(lime, bright, beam * 0.65 + uCorePulse * 0.35);
        float alpha = (0.48 + beam * 0.52 + uCorePulse * 0.3) * uAwaken;
        gl_FragColor = vec4(col, clamp(alpha, 0.0, 1.0));
      }
    `;

    const coreMat = new THREE.ShaderMaterial({
      uniforms,
      vertexShader: coreVertexShader,
      fragmentShader: coreFragmentShader,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });

    const ringSpecs = [
      { r: 3.1, tube: 0.048, p: 2, q: 3, rx: 0.45, ry: 0.2, rz: 0.1 },
      { r: 2.4, tube: 0.042, p: 3, q: 4, rx: -0.6, ry: 0.8, rz: -0.25 },
      { r: 1.75, tube: 0.038, p: 2, q: 5, rx: 0.9, ry: -0.4, rz: 0.5 },
    ];
    const coreMeshes = ringSpecs.map((spec) => {
      const geo = new THREE.TorusKnotGeometry(spec.r, spec.tube, 140, 10, spec.p, spec.q);
      const mesh = new THREE.Mesh(geo, coreMat);
      mesh.rotation.set(spec.rx, spec.ry, spec.rz);
      coreGroup.add(mesh);
      return mesh;
    });

    // Inner Nexus Sphere
    const nexusGeo = new THREE.IcosahedronGeometry(0.95, 2);
    const nexusMat = new THREE.MeshBasicMaterial({
      color: 0xc7ff4a,
      wireframe: true,
      transparent: true,
      opacity: 0.72,
      blending: THREE.AdditiveBlending,
    });
    const nexusMesh = new THREE.Mesh(nexusGeo, nexusMat);
    coreGroup.add(nexusMesh);

    // B. Organic Branching Loom Filaments (Custom GLSL Shader + Scroll Morph)
    const strandCount = loomState.isMobile ? 28 : 54;
    const segsPerStrand = loomState.isMobile ? 44 : 68;
    const totalVerts = strandCount * segsPerStrand;
    const positions = new Float32Array(totalVerts * 3);
    const targetPos = new Float32Array(totalVerts * 3);
    const progressAttr = new Float32Array(totalVerts);
    const seedAttr = new Float32Array(totalVerts);
    const indices = [];

    const nodePositions = [];
    const nodeSeeds = [];

    let vCursor = 0;
    for (let s = 0; s < strandCount; s++) {
      const seed = (s + 1) * 1.6180339;
      const angle = (s / strandCount) * Math.PI * 2 + Math.sin(seed) * 0.35;
      const laneY = ((s / Math.max(1, strandCount - 1)) - 0.5) * 13.5;
      const laneZ = ((s % 5) - 2) * 1.25 - 1.5;

      const pts = [];
      for (let k = 0; k < 5; k++) {
        const u = k / 4;
        const r = 1.6 + u * 23.0;
        const twist = angle + Math.sin(u * 4.2 + seed) * 0.55 + (u - 0.2) * 0.65;
        const px = 3.2 + Math.cos(twist) * r * 1.18;
        const py = 0.2 + Math.sin(twist) * r * 0.72 + Math.cos(seed * 2.1 + u * 3.0) * 1.4;
        const pz = -0.8 + Math.sin(seed * 1.7 + u * 5.0) * 5.4 - u * 2.2;
        pts.push(new THREE.Vector3(px, py, pz));
      }
      const curve = new THREE.CatmullRomCurve3(pts);

      for (let j = 0; j < segsPerStrand; j++) {
        const t = j / (segsPerStrand - 1);
        const pt = curve.getPoint(t);
        positions[vCursor * 3] = pt.x;
        positions[vCursor * 3 + 1] = pt.y;
        positions[vCursor * 3 + 2] = pt.z;

        // Structured horizontal telemetry lane target for scroll choreography
        targetPos[vCursor * 3] = -18 + t * 38;
        targetPos[vCursor * 3 + 1] = laneY + Math.sin(t * 6.28 + seed) * 0.14;
        targetPos[vCursor * 3 + 2] = laneZ;

        progressAttr[vCursor] = t;
        seedAttr[vCursor] = seed;

        if (j < segsPerStrand - 1) {
          indices.push(vCursor, vCursor + 1);
        }
        if (j % 16 === 8 && nodePositions.length < 750) {
          nodePositions.push(pt.x, pt.y, pt.z);
          nodeSeeds.push(seed + t * 3.1);
        }
        vCursor++;
      }
    }

    const strandGeo = new THREE.BufferGeometry();
    strandGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    strandGeo.setAttribute("aTargetPos", new THREE.BufferAttribute(targetPos, 3));
    strandGeo.setAttribute("aProgress", new THREE.BufferAttribute(progressAttr, 1));
    strandGeo.setAttribute("aSeed", new THREE.BufferAttribute(seedAttr, 1));
    strandGeo.setIndex(indices);

    const strandVertexShader = `
      attribute vec3 aTargetPos;
      attribute float aProgress;
      attribute float aSeed;

      uniform float uTime;
      uniform float uFilament;
      uniform float uExpand;
      uniform float uStructure;
      uniform vec3 uPointer;
      uniform float uPointerVel;
      uniform vec3 uRippleOrigin;
      uniform float uRippleAge;

      varying float vProgress;
      varying float vSeed;
      varying float vPointerGlow;
      varying float vRippleGlow;
      varying float vReveal;

      void main() {
        vProgress = aProgress;
        vSeed = aSeed;
        vReveal = smoothstep(aProgress * 0.85, aProgress * 0.85 + 0.18, uFilament);

        vec3 cosmic = position * (0.42 + 0.58 * uExpand);
        // Prime-harmonic non-repeating drift
        cosmic.x += sin(uTime * 0.37 + aSeed * 1.3 + aProgress * 4.1) * 0.34;
        cosmic.y += cos(uTime * 0.43 + aSeed * 1.7 + aProgress * 3.7) * 0.38;
        cosmic.z += sin(uTime * 0.29 + aSeed * 2.3 + aProgress * 5.3) * 0.45;

        vec3 pos = mix(cosmic, aTargetPos, uStructure);

        // Pointer influence field: bends strands smoothly + illuminates nearby segments
        vec2 delta = pos.xy - uPointer.xy;
        float dist = length(delta);
        float influence = exp(-dist * 0.28);
        vec2 pushDir = dist > 0.001 ? normalize(delta) : vec2(0.0, 1.0);
        pos.xy += pushDir * influence * (1.25 + uPointerVel * 0.7);
        pos.z += influence * 1.1;
        vPointerGlow = influence;

        // Click energy ripple wave
        float rDist = distance(pos.xy, uRippleOrigin.xy);
        float waveRadius = uRippleAge * 18.0;
        float waveBand = exp(-pow((rDist - waveRadius) * 0.55, 2.0)) * step(0.0, uRippleAge) * exp(-uRippleAge * 0.75);
        pos.z += waveBand * 1.65;
        pos.xy += normalize(pos.xy - uRippleOrigin.xy + vec2(0.0001)) * waveBand * 0.65;
        vRippleGlow = waveBand;

        gl_Position = projectionMatrix * modelViewMatrix * vec4(pos, 1.0);
      }
    `;

    const strandFragmentShader = `
      uniform float uTime;
      uniform float uCorePulse;
      varying float vProgress;
      varying float vSeed;
      varying float vPointerGlow;
      varying float vRippleGlow;
      varying float vReveal;

      void main() {
        vec3 baseLime = vec3(0.7804, 1.0, 0.2902);
        vec3 hotLime = vec3(0.95, 1.0, 0.78);
        // Non-repeating traveling energy pulses along branches
        float p1 = fract(vProgress - uTime * (0.14 + fract(vSeed * 0.31) * 0.12) + fract(vSeed));
        float pulse1 = smoothstep(0.86, 1.0, p1);
        float p2 = fract(vProgress * 1.7 - uTime * 0.23 + fract(vSeed * 0.73));
        float pulse2 = smoothstep(0.9, 1.0, p2);

        float edgeFade = smoothstep(0.0, 0.06, vProgress) * (1.0 - smoothstep(0.78, 1.0, vProgress) * 0.45);
        float intensity = 0.36 + pulse1 * 0.65 + pulse2 * 0.42 + vPointerGlow * 0.85 + vRippleGlow * 1.15 + uCorePulse * 0.24;
        vec3 col = mix(baseLime, hotLime, clamp(pulse1 * 0.65 + vPointerGlow * 0.5 + vRippleGlow * 0.8, 0.0, 1.0));
        gl_FragColor = vec4(col, clamp(intensity * edgeFade * vReveal, 0.0, 0.96));
      }
    `;

    const strandMat = new THREE.ShaderMaterial({
      uniforms,
      vertexShader: strandVertexShader,
      fragmentShader: strandFragmentShader,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const strandLines = new THREE.LineSegments(strandGeo, strandMat);
    scene.add(strandLines);

    // C. Multi-Depth Atmospheric Particles + Glowing Branch Nodes + Pointer Trail
    const bgParticleCount = loomState.isMobile ? 480 : 1450;
    const nodeCount = nodePositions.length / 3;
    const totalPts = bgParticleCount + nodeCount;
    const ptPos = new Float32Array(totalPts * 3);
    const ptSize = new Float32Array(totalPts);
    const ptSeed = new Float32Array(totalPts);
    const ptIsNode = new Float32Array(totalPts);

    for (let i = 0; i < bgParticleCount; i++) {
      ptPos[i * 3] = (Math.random() - 0.45) * 44;
      ptPos[i * 3 + 1] = (Math.random() - 0.5) * 28;
      ptPos[i * 3 + 2] = (Math.random() - 0.65) * 24;
      ptSize[i] = 2.2 + Math.random() * 4.0;
      ptSeed[i] = Math.random() * 100;
      ptIsNode[i] = 0;
    }
    for (let i = 0; i < nodeCount; i++) {
      const idx = bgParticleCount + i;
      ptPos[idx * 3] = nodePositions[i * 3];
      ptPos[idx * 3 + 1] = nodePositions[i * 3 + 1];
      ptPos[idx * 3 + 2] = nodePositions[i * 3 + 2];
      ptSize[idx] = 6.5 + (i % 3) * 2.5;
      ptSeed[idx] = nodeSeeds[i];
      ptIsNode[idx] = 1;
    }

    const ptGeo = new THREE.BufferGeometry();
    ptGeo.setAttribute("position", new THREE.BufferAttribute(ptPos, 3));
    ptGeo.setAttribute("aSize", new THREE.BufferAttribute(ptSize, 1));
    ptGeo.setAttribute("aSeed", new THREE.BufferAttribute(ptSeed, 1));
    ptGeo.setAttribute("aIsNode", new THREE.BufferAttribute(ptIsNode, 1));

    const ptMat = new THREE.ShaderMaterial({
      uniforms,
      vertexShader: `
        attribute float aSize;
        attribute float aSeed;
        attribute float aIsNode;
        uniform float uTime;
        uniform float uAwaken;
        uniform float uExpand;
        uniform float uStructure;
        uniform vec3 uPointer;
        uniform vec3 uRippleOrigin;
        uniform float uRippleAge;
        varying float vGlow;
        varying float vNode;
        void main() {
          vNode = aIsNode;
          vec3 pos = position * (0.5 + 0.5 * uExpand);
          pos.x += sin(uTime * 0.21 + aSeed) * (0.45 - uStructure * 0.25);
          pos.y += cos(uTime * 0.19 + aSeed * 1.3) * (0.45 - uStructure * 0.25);

          float dPtr = distance(pos.xy, uPointer.xy);
          float ptrGlow = exp(-dPtr * 0.32);

          float rDist = distance(pos.xy, uRippleOrigin.xy);
          float wave = exp(-pow((rDist - uRippleAge * 18.0) * 0.55, 2.0)) * step(0.0, uRippleAge) * exp(-uRippleAge * 0.75);

          vGlow = (0.35 + ptrGlow * 0.9 + wave * 1.2) * uAwaken;
          vec4 mv = modelViewMatrix * vec4(pos, 1.0);
          gl_PointSize = aSize * (1.0 + ptrGlow * 0.8 + wave) * (18.0 / max(4.0, -mv.z));
          gl_Position = projectionMatrix * mv;
        }
      `,
      fragmentShader: `
        varying float vGlow;
        varying float vNode;
        void main() {
          float d = length(gl_PointCoord - vec2(0.5));
          if (d > 0.5) discard;
          float soft = pow(1.0 - d * 2.0, vNode > 0.5 ? 1.8 : 2.6);
          vec3 col = mix(vec3(0.7804, 1.0, 0.2902), vec3(0.96, 1.0, 0.82), clamp(vGlow * 0.5, 0.0, 1.0));
          gl_FragColor = vec4(col, soft * clamp(vGlow, 0.0, 0.95));
        }
      `,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const particlePoints = new THREE.Points(ptGeo, ptMat);
    scene.add(particlePoints);

    // Fast pointer trail sparks
    const trailCount = 28;
    const trailPos = new Float32Array(trailCount * 3);
    const trailAlpha = new Float32Array(trailCount);
    const trailGeo = new THREE.BufferGeometry();
    trailGeo.setAttribute("position", new THREE.BufferAttribute(trailPos, 3));
    trailGeo.setAttribute("aAlpha", new THREE.BufferAttribute(trailAlpha, 1));
    const trailMat = new THREE.ShaderMaterial({
      vertexShader: `
        attribute float aAlpha;
        varying float vAlpha;
        void main() {
          vAlpha = aAlpha;
          vec4 mv = modelViewMatrix * vec4(position, 1.0);
          gl_PointSize = (6.0 + aAlpha * 10.0) * (14.0 / max(4.0, -mv.z));
          gl_Position = projectionMatrix * mv;
        }
      `,
      fragmentShader: `
        varying float vAlpha;
        void main() {
          float d = length(gl_PointCoord - vec2(0.5));
          if (d > 0.5) discard;
          float falloff = pow(1.0 - d * 2.0, 2.0);
          gl_FragColor = vec4(0.84, 1.0, 0.42, falloff * vAlpha * 0.75);
        }
      `,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const trailPoints = new THREE.Points(trailGeo, trailMat);
    scene.add(trailPoints);
    let trailHead = 0;

    // Render one clean static frame immediately
    const renderFrame = (nowSec, dt) => {
      uniforms.uTime.value = nowSec;
      loomState.openElapsed += dt;
      const tOpen = loomState.openElapsed;
      uniforms.uAwaken.value = 0.55 + 0.45 * smoothstep(0.0, 1.5, tOpen);
      uniforms.uFilament.value = 0.48 + 0.52 * smoothstep(1.2, 3.0, tOpen);
      uniforms.uExpand.value = 0.62 + 0.38 * smoothstep(2.6, 4.5, tOpen);
      uniforms.uStructure.value += (loomState.structureWeight - uniforms.uStructure.value) * Math.min(1, dt * 4.5);

      // Damped spring pointer tracking
      const damp = Math.min(1, dt * 6.5);
      loomState.pointerSmooth.x += (loomState.pointerNDC.x - loomState.pointerSmooth.x) * damp;
      loomState.pointerSmooth.y += (loomState.pointerNDC.y - loomState.pointerSmooth.y) * damp;
      loomState.pointerVel *= Math.pow(0.05, dt);

      uniforms.uPointer.value.set(loomState.pointerSmooth.x * 14, loomState.pointerSmooth.y * 8.5, 0);
      uniforms.uPointerVel.value = loomState.pointerVel;
      uniforms.uRippleOrigin.value.set(loomState.rippleOrigin.x, loomState.rippleOrigin.y, 0);
      uniforms.uRippleAge.value = nowSec - loomState.rippleStart;
      uniforms.uCorePulse.value = Math.pow(Math.max(0, Math.sin(nowSec * 0.85)), 6);

      // Core rotation + scroll camera flight
      if (!prefersReducedMotion) {
        coreMeshes[0].rotation.z += dt * 0.11;
        coreMeshes[1].rotation.y -= dt * 0.14;
        coreMeshes[2].rotation.x += dt * 0.09;
        nexusMesh.rotation.y += dt * 0.22;
      }
      coreGroup.position.x = 3.2 - uniforms.uStructure.value * 3.2;
      coreGroup.scale.setScalar(1.0 - uniforms.uStructure.value * 0.42);

      camera.position.x = -1.6 + loomState.pointerSmooth.x * 0.85 + uniforms.uStructure.value * 1.6;
      camera.position.y = 0.3 + loomState.pointerSmooth.y * 0.55 - loomState.scrollProgress * 1.4;
      camera.position.z = 21 - uniforms.uStructure.value * 4.2;
      camera.lookAt(1.0 * (1 - uniforms.uStructure.value), 0, -1);

      // Update fast pointer trail sparks
      if (!prefersReducedMotion && loomState.pointerVel > 0.25) {
        trailPos[trailHead * 3] = loomState.pointerSmooth.x * 13.5 + (Math.random() - 0.5) * 0.4;
        trailPos[trailHead * 3 + 1] = loomState.pointerSmooth.y * 8.2 + (Math.random() - 0.5) * 0.4;
        trailPos[trailHead * 3 + 2] = 0.5;
        trailAlpha[trailHead] = Math.min(1, loomState.pointerVel * 0.65);
        trailHead = (trailHead + 1) % trailCount;
      }
      for (let i = 0; i < trailCount; i++) {
        trailAlpha[i] = Math.max(0, trailAlpha[i] - dt * 1.8);
      }
      trailGeo.attributes.position.needsUpdate = true;
      trailGeo.attributes.aAlpha.needsUpdate = true;

      renderer.render(scene, camera);
    };

      // Verify shader compilation and initial frame render succeed before claiming WebGL active
      renderer.compile(scene, camera);
      const programs = (renderer.info && renderer.info.programs) || [];
      if (programs.some((p) => p.diagnostics && p.diagnostics.runnable === false)) {
        throw new Error("WebGL shader program failed compilation");
      }

      renderFrame(0.01, 0.016);
      if (gl.isContextLost()) {
        throw new Error("WebGL context lost after initial render");
      }

      if (engineLabelEl) {
        const glKind = renderer.capabilities && renderer.capabilities.isWebGL2 ? "WEBGL2" : "WEBGL";
        engineLabelEl.textContent = prefersReducedMotion
          ? `${glKind} // REDUCED MOTION`
          : `${glKind} // GPU SHADERS`;
      }

      if (prefersReducedMotion) return true;

      let lastTs = performance.now();
      let slowFrames = 0;

      const tick = (ts) => {
        if (contextLost) return;
        rafId = window.requestAnimationFrame(tick);
        if (document.hidden) {
          lastTs = ts;
          return;
        }
        const dt = Math.min(0.05, Math.max(0.001, (ts - lastTs) * 0.001));
        lastTs = ts;
        if (dt > 0.033) {
          slowFrames++;
          if (slowFrames > 45 && loomState.qualityScale > 0.75) {
            loomState.qualityScale = 0.75;
            setSize();
          }
        } else {
          slowFrames = Math.max(0, slowFrames - 1);
        }
        renderFrame(ts * 0.001, dt);
      };
      rafId = window.requestAnimationFrame(tick);
      document.addEventListener("visibilitychange", () => {
        if (!document.hidden) lastTs = performance.now();
      });
      return true;
    } catch {
      canvas.removeEventListener("webglcontextlost", onContextLost);
      window.removeEventListener("resize", onResize);
      try {
        renderer.dispose();
      } catch {
        // ignore cleanup error
      }
      return false;
    }
  }

  // Fallback self-contained Canvas2D Intelligence Loom (if offline / no WebGL)
  function initCanvasFallbackLoom() {
    if (!canvas) return;
    let ctx = canvas.getContext("2d");
    if (!ctx && typeof canvas.replaceWith === "function" && typeof document.createElement === "function") {
      // A failed WebGL setup locks the original canvas context type; swap in a clean canvas element
      const freshCanvas = document.createElement("canvas");
      freshCanvas.id = canvas.id || "loom-canvas";
      freshCanvas.className = canvas.className || "loom-canvas";
      canvas.replaceWith(freshCanvas);
      canvas = freshCanvas;
      ctx = canvas.getContext("2d");
    }
    if (!ctx) return;

    if (engineLabelEl) {
      engineLabelEl.textContent = prefersReducedMotion ? "CANVAS2D // REDUCED MOTION" : "CANVAS2D // ADAPTIVE";
    }

    let width = 0;
    let height = 0;
    let dpr = 1;
    const resize = () => {
      width = window.innerWidth;
      height = Math.max(1, window.innerHeight);
      loomState.isMobile = width < 768;
      dpr = Math.min(window.devicePixelRatio || 1, loomState.isMobile ? 1.5 : 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize, { passive: true });

    const strandCount = loomState.isMobile ? 20 : 38;
    const particleCount = loomState.isMobile ? 65 : 140;
    const particles = Array.from({ length: particleCount }, (_, i) => ({
      x: Math.random(),
      y: Math.random(),
      vx: (Math.random() - 0.5) * 0.014,
      vy: (Math.random() - 0.5) * 0.014,
      r: 0.9 + (i % 3) * 0.7,
      phase: Math.random() * Math.PI * 2,
    }));
    const trails = [];

    const draw = (nowSec, dt) => {
      loomState.openElapsed += dt;
      const tOpen = loomState.openElapsed;
      const awaken = 0.58 + 0.42 * smoothstep(0.0, 1.5, tOpen);
      const filReveal = 0.52 + 0.48 * smoothstep(1.2, 3.0, tOpen);
      const expand = 0.64 + 0.36 * smoothstep(2.6, 4.5, tOpen);
      loomState.pointerSmooth.x += (loomState.pointerNDC.x - loomState.pointerSmooth.x) * Math.min(1, dt * 7);
      loomState.pointerSmooth.y += (loomState.pointerNDC.y - loomState.pointerSmooth.y) * Math.min(1, dt * 7);
      loomState.pointerVel *= Math.pow(0.05, dt);

      const px = (loomState.pointerSmooth.x * 0.5 + 0.5) * width;
      const py = (-loomState.pointerSmooth.y * 0.5 + 0.5) * height;
      const rippleAge = nowSec - loomState.rippleStart;
      const rippleX = (loomState.rippleOrigin.x / 26 + 0.5) * width;
      const rippleY = (-loomState.rippleOrigin.y / 16 + 0.5) * height;
      const rippleRadius = rippleAge >= 0 ? rippleAge * 420 : -1;

      ctx.clearRect(0, 0, width, height);

      const coreX = width * (0.64 - loomState.structureWeight * 0.14);
      const coreY = height * 0.48;
      const corePulse = Math.pow(Math.max(0, Math.sin(nowSec * 0.9)), 6);

      // Core atmospheric halo
      const grad = ctx.createRadialGradient(coreX, coreY, 8, coreX, coreY, 260 * expand);
      grad.addColorStop(0, `rgba(199, 255, 74, ${(0.34 + corePulse * 0.22) * awaken})`);
      grad.addColorStop(0.45, `rgba(130, 210, 42, ${0.12 * awaken})`);
      grad.addColorStop(1, "rgba(199, 255, 74, 0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(coreX, coreY, 260 * expand, 0, Math.PI * 2);
      ctx.fill();

      // Interwoven Intelligence Core rings (Option D)
      ctx.save();
      ctx.translate(coreX, coreY);
      for (let r = 0; r < 3; r++) {
        ctx.save();
        ctx.rotate(nowSec * (r % 2 === 0 ? 0.16 : -0.21) + r * 1.05);
        ctx.strokeStyle = `rgba(199, 255, 74, ${(0.48 + corePulse * 0.3) * awaken})`;
        ctx.lineWidth = 1.65;
        ctx.beginPath();
        ctx.ellipse(0, 0, (112 - r * 20) * expand, (44 - r * 6) * expand, 0, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
      ctx.restore();

      // Branching Loom Filaments
      const segs = 26;
      for (let s = 0; s < strandCount; s++) {
        const seed = s * 1.618;
        const baseAngle = (s / strandCount) * Math.PI * 2;
        const laneY = ((s / Math.max(1, strandCount - 1)) * 0.78 + 0.11) * height;
        ctx.beginPath();
        for (let j = 0; j <= segs; j++) {
          const t = j / segs;
          if (t > filReveal) break;
          const r = (30 + t * Math.max(width, height) * 0.75) * expand;
          const ang = baseAngle + Math.sin(t * 4.1 + seed + nowSec * 0.32) * 0.38;
          let x = coreX + Math.cos(ang) * r;
          let y = coreY + Math.sin(ang) * r * 0.72;
          // Scroll morph toward structured horizontal data lanes
          x = x * (1 - loomState.structureWeight) + t * width * loomState.structureWeight;
          y = y * (1 - loomState.structureWeight) + laneY * loomState.structureWeight;

          const dx = x - px;
          const dy = y - py;
          const dist = Math.hypot(dx, dy);
          if (dist < 180 && dist > 0.5) {
            const push = Math.exp(-dist * 0.015) * (28 + loomState.pointerVel * 18);
            x += (dx / dist) * push;
            y += (dy / dist) * push;
          }
          if (j === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        const pulse = Math.pow(Math.max(0, Math.sin(nowSec * 1.4 - seed)), 4);
        ctx.strokeStyle = `rgba(199, 255, 74, ${(0.22 + pulse * 0.36) * awaken})`;
        ctx.lineWidth = 1.15 + pulse * 0.9;
        ctx.stroke();
      }

      // Click ripple
      if (rippleRadius > 0 && rippleAge < 2.2) {
        ctx.strokeStyle = `rgba(199, 255, 74, ${Math.max(0, 0.7 * (1 - rippleAge / 2.2))})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(rippleX, rippleY, rippleRadius, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Atmospheric particles & pointer trail
      particles.forEach((p) => {
        if (!prefersReducedMotion) {
          p.x = (p.x + p.vx * dt + 1) % 1;
          p.y = (p.y + p.vy * dt + 1) % 1;
        }
        const x = p.x * width;
        const y = p.y * height;
        const near = Math.exp(-Math.hypot(x - px, y - py) * 0.012);
        ctx.fillStyle = `rgba(199, 255, 74, ${(0.22 + near * 0.7) * awaken})`;
        ctx.beginPath();
        ctx.arc(x, y, p.r * (1 + near * 0.9), 0, Math.PI * 2);
        ctx.fill();
      });

      if (!prefersReducedMotion && loomState.pointerVel > 0.25) {
        trails.push({ x: px, y: py, alpha: 0.75 });
        if (trails.length > 24) trails.shift();
      }
      for (let i = trails.length - 1; i >= 0; i--) {
        const tr = trails[i];
        tr.alpha -= dt * 1.9;
        if (tr.alpha <= 0) {
          trails.splice(i, 1);
          continue;
        }
        ctx.fillStyle = `rgba(218, 255, 118, ${tr.alpha})`;
        ctx.beginPath();
        ctx.arc(tr.x, tr.y, 2.6 * tr.alpha, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    draw(0.01, 0.016);
    if (prefersReducedMotion) return;

    let last = performance.now();
    const tick = (ts) => {
      window.requestAnimationFrame(tick);
      if (document.hidden) {
        last = ts;
        return;
      }
      const dt = Math.min(0.05, Math.max(0.001, (ts - last) * 0.001));
      last = ts;
      draw(ts * 0.001, dt);
    };
    window.requestAnimationFrame(tick);
  }

  // Boot Three.js WebGL Loom when available, otherwise fall back honestly to Canvas2D
  (async () => {
    const startedWebGL = await initThreeLoom();
    if (!startedWebGL) {
      initCanvasFallbackLoom();
    }
  })();

  // =========================================================================
  // 4. INTERACTIVE 5-STAGE LOOP INSPECTOR
  // =========================================================================
  const STAGE_DETAILS = {
    "01": {
      code: "STAGE 01 // OBSERVE",
      heading: "Hierarchical Trace → Span → ProviderAttempt telemetry",
      desc: "Record logical traces, nested LLM/tool spans, and individual provider retry/fallback attempts—or start quickly with eco.track(). Metadata-only capture is enabled by default.",
      api: "eco.start_trace() · eco.track() · @track",
    },
    "02": {
      code: "STAGE 02 // DETECT",
      heading: "Five independent, project-scoped inefficiency detectors",
      desc: "Surface exact duplicates via SHA-256 request hashes, lexical/embedding similarity clusters, oversized context prefixes, cost concentration, and latency/retry spikes.",
      api: "eco.detect_inefficiencies(project=...)",
    },
    "03": {
      code: "STAGE 03 // ANALYZE",
      heading: "Trace-aware analytics with explicit metric provenance",
      desc: "Count logical requests without double-counting retry attempts, compute P50/P95 and sample-gated P99 latencies, and separate provider-reported tokens from unavailable payloads.",
      api: "eco.analyze_traces(project=...)",
    },
    "04": {
      code: "STAGE 04 // OPTIMIZE",
      heading: "Developer-controlled, evidence-backed recommendations",
      desc: "Receive structured findings covering caching, context trimming, model selection, and retry policy—complete with risk notes and verification methods. Never auto-mutates traffic.",
      api: "eco.recommend_optimizations(project=...)",
    },
    "05": {
      code: "STAGE 05 // MEASURE",
      heading: "Baseline-vs-optimized comparison without fabricated savings",
      desc: "Evaluate token, latency, cost, and error-rate deltas across verified baseline and optimized trace sets before claiming any efficiency gain.",
      api: "eco.measure_optimization(baseline, optimized)",
    },
  };

  const stageBtns = document.querySelectorAll(".stage-btn[data-stage]");
  const inspectorCode = document.getElementById("inspector-code");
  const inspectorHeading = document.getElementById("inspector-heading");
  const inspectorDesc = document.getElementById("inspector-desc");
  const inspectorApi = document.getElementById("inspector-api");

  stageBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const detail = STAGE_DETAILS[btn.dataset.stage];
      if (!detail) return;
      stageBtns.forEach((b) => {
        b.classList.remove("is-active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("is-active");
      btn.setAttribute("aria-selected", "true");
      if (inspectorCode) inspectorCode.textContent = detail.code;
      if (inspectorHeading) inspectorHeading.textContent = detail.heading;
      if (inspectorDesc) inspectorDesc.textContent = detail.desc;
      if (inspectorApi) inspectorApi.textContent = detail.api;
    });
  });

  // =========================================================================
  // 5. ILLUSTRATIVE DASHBOARD SHOWCASE
  // =========================================================================
  const SAMPLE_WINDOWS = {
    "24h": {
      requests: "12,486",
      requestsNote: "Retries grouped · Sample data",
      tokens: "2.84M",
      tokensNote: "98.4% usage coverage · Sample",
      latency: "428",
      latencyNote: "P95: 912 ms · Sample data",
      repeats: "18.4%",
      repeatsNote: "2,297 repeat hits · Sample",
      subtitle: "Requests per 2h interval (24H) · Illustrative sample",
      bars: [
        { label: "00h", pct: 34, req: "540", tok: "122K" },
        { label: "02h", pct: 26, req: "412", tok: "94K" },
        { label: "04h", pct: 22, req: "348", tok: "79K" },
        { label: "06h", pct: 48, req: "760", tok: "173K" },
        { label: "08h", pct: 72, req: "1,142", tok: "260K" },
        { label: "10h", pct: 86, req: "1,364", tok: "310K" },
        { label: "12h", pct: 78, req: "1,238", tok: "281K" },
        { label: "14h", pct: 94, req: "1,492", tok: "339K" },
        { label: "16h", pct: 88, req: "1,396", tok: "318K" },
        { label: "18h", pct: 66, req: "1,048", tok: "238K" },
        { label: "20h", pct: 58, req: "920", tok: "209K" },
        { label: "22h", pct: 46, req: "826", tok: "188K" },
      ],
    },
    "7d": {
      requests: "84,910",
      requestsNote: "Logical traces across 7 days · Sample",
      tokens: "19.3M",
      tokensNote: "97.9% usage coverage · Sample",
      latency: "441",
      latencyNote: "P95: 954 ms · Sample data",
      repeats: "19.1%",
      repeatsNote: "16,217 repeat hits · Sample",
      subtitle: "Daily request volume (7D) · Illustrative sample",
      bars: [
        { label: "D-6", pct: 64, req: "10,410", tok: "2.37M" },
        { label: "D-5", pct: 72, req: "11,720", tok: "2.66M" },
        { label: "D-4", pct: 80, req: "13,040", tok: "2.96M" },
        { label: "D-3", pct: 76, req: "12,380", tok: "2.81M" },
        { label: "D-2", pct: 92, req: "14,980", tok: "3.41M" },
        { label: "D-1", pct: 84, req: "13,680", tok: "3.11M" },
        { label: "Mon", pct: 54, req: "8,700", tok: "1.98M" },
        { label: "Tue", pct: 68, req: "11,050", tok: "2.51M" },
        { label: "Wed", pct: 86, req: "14,010", tok: "3.19M" },
        { label: "Thu", pct: 95, req: "15,480", tok: "3.52M" },
        { label: "Fri", pct: 88, req: "14,320", tok: "3.26M" },
        { label: "Now", pct: 62, req: "10,120", tok: "2.30M" },
      ],
    },
    "30d": {
      requests: "348,240",
      requestsNote: "Logical traces across 30 days · Sample",
      tokens: "79.6M",
      tokensNote: "98.1% usage coverage · Sample",
      latency: "415",
      latencyNote: "P95: 890 ms · Sample data",
      repeats: "17.6%",
      repeatsNote: "61,290 repeat hits · Sample",
      subtitle: "Periodic request volume (30D) · Illustrative sample",
      bars: [
        { label: "W1", pct: 52, req: "24,100", tok: "5.51M" },
        { label: "W2", pct: 58, req: "26,880", tok: "6.14M" },
        { label: "W3", pct: 64, req: "29,650", tok: "6.78M" },
        { label: "W4", pct: 61, req: "28,240", tok: "6.45M" },
        { label: "W5", pct: 70, req: "32,410", tok: "7.41M" },
        { label: "W6", pct: 74, req: "34,270", tok: "7.83M" },
        { label: "W7", pct: 68, req: "31,490", tok: "7.20M" },
        { label: "W8", pct: 82, req: "37,980", tok: "8.68M" },
        { label: "W9", pct: 79, req: "36,590", tok: "8.36M" },
        { label: "W10", pct: 88, req: "40,760", tok: "9.31M" },
        { label: "W11", pct: 94, req: "43,540", tok: "9.95M" },
        { label: "W12", pct: 86, req: "39,830", tok: "9.10M" },
      ],
    },
  };

  const kpiEls = {
    requests: document.getElementById("kpi-requests"),
    requestsNote: document.getElementById("kpi-requests-note"),
    tokens: document.getElementById("kpi-tokens"),
    tokensNote: document.getElementById("kpi-tokens-note"),
    latency: document.getElementById("kpi-latency"),
    latencyNote: document.getElementById("kpi-latency-note"),
    repeats: document.getElementById("kpi-repeats"),
    repeatsNote: document.getElementById("kpi-repeats-note"),
    subtitle: document.getElementById("chart-subtitle"),
  };
  const barChartEl = document.getElementById("dash-bar-chart");
  const chartReadoutEl = document.getElementById("chart-readout");
  const rangeBtns = document.querySelectorAll(".seg-btn[data-range]");

  const renderRange = (rangeKey) => {
    const data = SAMPLE_WINDOWS[rangeKey];
    if (!data || !barChartEl) return;
    if (kpiEls.requests) kpiEls.requests.textContent = data.requests;
    if (kpiEls.requestsNote) kpiEls.requestsNote.textContent = data.requestsNote;
    if (kpiEls.tokens) kpiEls.tokens.textContent = data.tokens;
    if (kpiEls.tokensNote) kpiEls.tokensNote.textContent = data.tokensNote;
    if (kpiEls.latency) kpiEls.latency.textContent = data.latency;
    if (kpiEls.latencyNote) kpiEls.latencyNote.textContent = data.latencyNote;
    if (kpiEls.repeats) kpiEls.repeats.textContent = data.repeats;
    if (kpiEls.repeatsNote) kpiEls.repeatsNote.textContent = data.repeatsNote;
    if (kpiEls.subtitle) kpiEls.subtitle.textContent = data.subtitle;

    barChartEl.textContent = "";
    data.bars.forEach((item, idx) => {
      const col = document.createElement("div");
      col.className = "chart-col";
      col.setAttribute("role", "listitem");

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chart-bar-btn";
      btn.style.height = `${item.pct}%`;
      btn.setAttribute("aria-label", `Sample ${item.label}: ${item.req} requests, ${item.tok} tokens`);

      const selectBar = () => {
        barChartEl.querySelectorAll(".chart-bar-btn").forEach((b) => b.classList.remove("is-selected"));
        btn.classList.add("is-selected");
        if (chartReadoutEl) {
          chartReadoutEl.textContent = `${item.label} · ${item.req} req · ${item.tok} tokens (Sample)`;
        }
      };

      if (idx === 7) selectBar();
      btn.addEventListener("mouseenter", selectBar);
      btn.addEventListener("focus", selectBar);
      btn.addEventListener("click", selectBar);

      const label = document.createElement("span");
      label.className = "chart-xlabel";
      label.textContent = item.label;

      col.appendChild(btn);
      col.appendChild(label);
      barChartEl.appendChild(col);
    });
  };

  rangeBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      rangeBtns.forEach((b) => {
        b.classList.remove("is-active");
        b.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("is-active");
      btn.setAttribute("aria-pressed", "true");
      renderRange(btn.dataset.range);
    });
  });
  renderRange("24h");

  // =========================================================================
  // 6. SDK CODE TABS & CLIPBOARD COPY
  // =========================================================================
  const SDK_SNIPPETS = {
    track: {
      filename: "quickstart_track.py",
      code: `from ecotrace import EcoTrace

with EcoTrace(project="support-copilot", storage="sqlite") as eco:
    result = eco.track(
        provider="openrouter",
        model="openai/gpt-4o-mini",
        prompt="Where is my order?",
        response={
            "choices": [{"message": {"content": "Your order is on its way."}}],
            "usage": {"prompt_tokens": 14, "completion_tokens": 7, "total_tokens": 21},
        },
        latency_ms=420,
    )
    print(f"Tokens: {result.event.total_tokens} | Duplicate: {result.is_duplicate}")`,
    },
    trace: {
      filename: "trace_telemetry.py",
      code: `from ecotrace import EcoTrace, EcoTraceConfig

eco = EcoTrace(
    config=EcoTraceConfig(
        project="support-copilot",
        storage="sqlite",
        storage_path="ecotrace.db",
    )
)

with eco.start_trace(name="chat_turn", metadata={"environment": "development"}) as trace:
    with trace.start_span(name="llm_generation", kind="llm") as span:
        with span.attempt(provider="openrouter", model="openai/gpt-4o-mini", prompt="How do I cache LLM calls?") as att:
            att.set_response({
                "choices": [{"message": {"content": "Use deterministic request hashes."}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            })

report = eco.analyze_traces(project="support-copilot")
print(f"Logical requests: {report.total_requests} | Reported tokens: {report.tokens.total_tokens}")
eco.close()`,
    },
    instrument: {
      filename: "openai_compatible_instrument.py",
      code: `from ecotrace import EcoTrace
from ecotrace.integrations.openai import instrument

with EcoTrace(project="support-copilot", storage="sqlite") as eco:
    client = instrument(eco, my_openai_compatible_client)
    resp = client.chat.completions.create(
        model="openai/gpt-4o-mini",
        messages=[{"role": "user", "content": "Where is my order?"}],
    )`,
    },
  };

  const codeTabs = document.querySelectorAll(".code-tab[data-snippet]");
  const snippetFilename = document.getElementById("snippet-filename");
  const codeBlock = document.getElementById("sdk-code-block");

  codeTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const entry = SDK_SNIPPETS[tab.dataset.snippet];
      if (!entry || !codeBlock) return;
      codeTabs.forEach((t) => {
        t.classList.remove("is-active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("is-active");
      tab.setAttribute("aria-selected", "true");
      if (snippetFilename) snippetFilename.textContent = entry.filename;
      codeBlock.textContent = entry.code;
    });
  });

  document.querySelectorAll(".copy-btn[data-copy-target]").forEach((btn) => {
    const defaultLabel = btn.textContent.trim();
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      const text = target.textContent.trim();
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        }
        btn.textContent = "COPIED";
      } catch {
        btn.textContent = "COPY FAILED";
      }
      window.setTimeout(() => {
        btn.textContent = defaultLabel;
      }, 1500);
    });
  });

  const yearEl = document.getElementById("copyright-year");
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }
})();

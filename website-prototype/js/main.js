(() => {
  "use strict";

  document.documentElement.classList.add("js-ready");

  // 1. Mobile Navigation Drawer
  const menuToggle = document.querySelector(".menu-toggle");
  const navLinks = document.querySelector(".nav-links");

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

    navLinks.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", closeMenu);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && navLinks.classList.contains("is-open")) {
        closeMenu();
        menuToggle.focus();
      }
    });
  }

  // 2. Scroll Reveal Observer
  const revealNodes = document.querySelectorAll("[data-reveal]");
  const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (prefersReducedMotion || !("IntersectionObserver" in window)) {
    revealNodes.forEach((node) => node.classList.add("is-visible"));
  } else {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -24px 0px" }
    );

    revealNodes.forEach((node) => observer.observe(node));
  }

  // 3. Interactive Illustrative Dashboard Preview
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
      subtitle: "Requests per 2h interval (24H) · Illustrative sample series",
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
        { label: "22h", pct: 46, req: "826", tok: "188K" }
      ]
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
      subtitle: "Daily request volume (7D) · Illustrative sample series",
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
        { label: "Now", pct: 62, req: "10,120", tok: "2.30M" }
      ]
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
      subtitle: "Periodic request volume (30D) · Illustrative sample series",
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
        { label: "W12", pct: 86, req: "39,830", tok: "9.10M" }
      ]
    }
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
    subtitle: document.getElementById("chart-subtitle")
  };
  const barChartEl = document.getElementById("dash-bar-chart");
  const chartReadoutEl = document.getElementById("chart-readout");
  const rangeBtns = document.querySelectorAll(".seg-btn[data-range]");

  const renderDashboardRange = (rangeKey) => {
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

    barChartEl.innerHTML = "";
    data.bars.forEach((item, index) => {
      const col = document.createElement("div");
      col.className = "chart-col";
      col.setAttribute("role", "listitem");

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chart-bar-btn";
      btn.style.height = `${item.pct}%`;
      btn.setAttribute(
        "aria-label",
        `Sample interval ${item.label}: ${item.req} requests, ${item.tok} tokens`
      );
      if (index === 7) {
        btn.classList.add("is-selected");
        if (chartReadoutEl) {
          chartReadoutEl.textContent = `${item.label} · ${item.req} req · ${item.tok} tokens (Sample)`;
        }
      }

      const selectBar = () => {
        barChartEl.querySelectorAll(".chart-bar-btn").forEach((b) => b.classList.remove("is-selected"));
        btn.classList.add("is-selected");
        if (chartReadoutEl) {
          chartReadoutEl.textContent = `${item.label} · ${item.req} req · ${item.tok} tokens (Sample)`;
        }
      };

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
      renderDashboardRange(btn.dataset.range);
    });
  });

  renderDashboardRange("24h");

  // 4. Interactive 5-Stage EcoTrace Loop Inspector
  const STAGE_DETAILS = {
    "01": {
      code: "STAGE 01 // OBSERVE",
      heading: "Hierarchical Trace → Span → ProviderAttempt telemetry",
      desc: "Record logical traces, nested LLM/tool spans, and individual provider retry/fallback attempts—or start quickly with eco.track(). Metadata-only capture is enabled by default.",
      api: "eco.start_trace() · eco.track() · @track"
    },
    "02": {
      code: "STAGE 02 // DETECT",
      heading: "Five independent, project-scoped inefficiency detectors",
      desc: "Surface exact duplicates via SHA-256 request hashes, lexical/embedding similarity clusters, oversized context prefixes, cost concentration, and latency/retry spikes.",
      api: "eco.detect_inefficiencies(project=...)"
    },
    "03": {
      code: "STAGE 03 // ANALYZE",
      heading: "Trace-aware analytics with explicit metric provenance",
      desc: "Count logical requests without double-counting retry attempts, compute P50/P95 and sample-gated P99 latencies, and separate provider-reported tokens from unavailable payloads.",
      api: "eco.analyze_traces(project=...)"
    },
    "04": {
      code: "STAGE 04 // OPTIMIZE",
      heading: "Developer-controlled, evidence-backed recommendations",
      desc: "Receive structured findings covering caching, context trimming, model selection, and retry policy—complete with risk notes and verification methods. Never auto-mutates traffic.",
      api: "eco.recommend_optimizations(project=...)"
    },
    "05": {
      code: "STAGE 05 // MEASURE",
      heading: "Baseline-vs-optimized comparison without fabricated savings",
      desc: "Evaluate token, latency, cost, and error-rate deltas across verified baseline and optimized trace sets before claiming any efficiency gain.",
      api: "eco.measure_optimization(baseline, optimized)"
    }
  };

  const stageBtns = document.querySelectorAll(".stage-card[data-stage]");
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

  // 5. Verified SDK Code Snippet Tabs
  const SDK_SNIPPETS = {
    track: {
      filename: "quickstart_track.py",
      code: `from ecotrace import EcoTrace

with EcoTrace(project="shopeasy", storage="sqlite", capture_content=True) as eco:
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
    print(f"Tokens: {result.event.total_tokens} | Duplicate: {result.is_duplicate}")`
    },
    trace: {
      filename: "trace_telemetry.py",
      code: `from ecotrace import EcoTrace, EcoTraceConfig

eco = EcoTrace(
    config=EcoTraceConfig(
        project="customer-chatbot",
        storage="sqlite",
        storage_path="ecotrace.db",
    )
)

with eco.start_trace(name="chat_turn", metadata={"environment": "development"}) as trace:
    with trace.start_span(name="llm_generation", kind="llm") as span:
        with span.attempt(provider="openrouter", model="openai/gpt-4o-mini", prompt="How do I cache LLM calls?") as att:
            raw_response = {
                "choices": [{"message": {"content": "Use deterministic request hashes."}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            }
            att.set_response(raw_response)

report = eco.analyze_traces(project="customer-chatbot")
print(f"Logical requests: {report.total_requests} | Reported tokens: {report.tokens.total_tokens}")
eco.close()`
    },
    instrument: {
      filename: "openai_compatible_instrument.py",
      code: `from ecotrace import EcoTrace
from ecotrace.integrations.openai import instrument

with EcoTrace(project="shopeasy", storage="sqlite", capture_content=True) as eco:
    client = instrument(eco, my_openai_compatible_client)
    resp = client.chat.completions.create(
        model="openai/gpt-4o-mini",
        messages=[{"role": "user", "content": "Where is my order?"}],
    )`
    }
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

  // 6. Copy to Clipboard Buttons
  document.querySelectorAll(".copy-btn[data-copy-target]").forEach((btn) => {
    const defaultLabel = btn.textContent.trim();
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      const text = target.textContent.trim();
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const area = document.createElement("textarea");
          area.value = text;
          area.style.position = "fixed";
          area.style.opacity = "0";
          document.body.appendChild(area);
          area.select();
          document.execCommand("copy");
          document.body.removeChild(area);
        }
        btn.textContent = "COPIED";
      } catch {
        btn.textContent = "COPY FAILED";
      }
      window.setTimeout(() => {
        btn.textContent = defaultLabel;
      }, 1600);
    });
  });

  // 7. Dynamic Copyright Year
  const yearEl = document.getElementById("copyright-year");
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }
})();

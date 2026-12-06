(() => {
  const menuBtn = document.querySelector("[data-menu-toggle]");
  const mobileDrawer = document.querySelector("[data-mobile-drawer]");
  if (menuBtn && mobileDrawer) {
    menuBtn.addEventListener("click", () => {
      const open = mobileDrawer.classList.toggle("is-open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
  }

  const sidebarBtn = document.querySelector("[data-sidebar-toggle]");
  const docsSidebar = document.querySelector("[data-docs-sidebar]");
  if (sidebarBtn && docsSidebar) {
    sidebarBtn.addEventListener("click", () => {
      const open = docsSidebar.classList.toggle("is-open");
      sidebarBtn.setAttribute("aria-expanded", String(open));
    });
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }

  document.querySelectorAll("[data-copy-target], [data-copy-text], .copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      let text = btn.getAttribute("data-copy-text") || "";
      const selector = btn.getAttribute("data-copy-target");
      if (!text && selector) {
        const el = document.querySelector(selector);
        text = el ? el.textContent.trim() : "";
      }
      if (!text) {
        const wrap = btn.closest(".code-wrap, .terminal-bar");
        const codeEl = wrap ? wrap.querySelector("code") : null;
        text = codeEl ? codeEl.textContent.trim() : "";
      }
      if (!text) return;

      const original = btn.textContent;
      try {
        await copyText(text);
        btn.textContent = "Copied";
        btn.classList.add("is-copied");
        setTimeout(() => {
          btn.textContent = original;
          btn.classList.remove("is-copied");
        }, 1800);
      } catch {
        btn.textContent = "Failed";
        setTimeout(() => {
          btn.textContent = original;
        }, 1800);
      }
    });
  });

  // Interactive orbital node readout on homepage
  const orbitNodes = Array.from(document.querySelectorAll("[data-orbit-node]"));
  const orbitReadout = document.querySelector("[data-orbit-readout]");
  if (orbitNodes.length && orbitReadout) {
    orbitNodes.forEach((node) => {
      const activate = () => {
        orbitNodes.forEach((n) => n.classList.remove("is-active"));
        node.classList.add("is-active");
        const msg = node.getAttribute("data-orbit-info");
        if (msg) orbitReadout.textContent = msg;
      };
      node.addEventListener("click", activate);
      node.addEventListener("mouseenter", activate);
    });
  }

  // Docs hub filter
  const hubFilter = document.querySelector("[data-docs-filter]");
  if (hubFilter) {
    const cards = Array.from(document.querySelectorAll("[data-doc-card]"));
    hubFilter.addEventListener("input", () => {
      const q = hubFilter.value.trim().toLowerCase();
      cards.forEach((card) => {
        const match = !q || (card.textContent || "").toLowerCase().includes(q);
        card.style.display = match ? "" : "none";
      });
    });
  }

  // Sidebar live search filter
  const sidebarSearch = document.querySelector("[data-sidebar-search]");
  if (sidebarSearch && docsSidebar) {
    const groups = Array.from(docsSidebar.querySelectorAll(".sidebar-group"));
    sidebarSearch.addEventListener("input", () => {
      const q = sidebarSearch.value.trim().toLowerCase();
      groups.forEach((group) => {
        const items = Array.from(group.querySelectorAll("li"));
        let visible = 0;
        items.forEach((li) => {
          const match = !q || (li.textContent || "").toLowerCase().includes(q);
          li.style.display = match ? "" : "none";
          if (match) visible += 1;
        });
        group.style.display = visible > 0 ? "" : "none";
      });
    });
  }

  // Lightweight syntax highlighting for pre > code blocks
  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function highlightLine(line) {
    const trimmed = line.trim();
    if (trimmed.startsWith("#")) {
      return `<span class="tok-comment">${escapeHtml(line)}</span>`;
    }
    let out = escapeHtml(line);
    out = out.replace(/(https?:\/\/[^\s"'`<>\\]+)/g, '<span class="tok-url">$1</span>');
    out = out.replace(/\b(curl|sudo|bash|git|cd|npm|docker|openssl|grep|mkdir|chmod)\b/g, '<span class="tok-cmd">$1</span>');
    out = out.replace(/(\s--?[A-Za-z0-9-]+)/g, '<span class="tok-flag">$1</span>');
    out = out.replace(/\b([A-Z][A-Z0-9_]{2,}=)/g, '<span class="tok-var">$1</span>');
    return out;
  }

  document.querySelectorAll("pre code:not([data-no-highlight])").forEach((codeEl) => {
    const raw = codeEl.textContent || "";
    const lines = raw.split("\n");
    codeEl.innerHTML = lines.map(highlightLine).join("\n");
  });

  // Subtle entrance reveal respecting prefers-reduced-motion
  const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const reveals = Array.from(document.querySelectorAll(".reveal"));
  if (!reduceMotion && !window.location.hash && "IntersectionObserver" in window && reveals.length) {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.remove("is-pending");
            io.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.05 }
    );
    reveals.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top > window.innerHeight * 0.98) {
        el.classList.add("is-pending");
        io.observe(el);
      }
    });
  }

  // Blog hub live category, tag & search filtering
  const blogGrid = document.querySelector("[data-blog-grid]");
  if (blogGrid) {
    const blogCards = Array.from(blogGrid.querySelectorAll("[data-blog-card]"));
    const searchInput = document.querySelector("[data-blog-filter]");
    const catButtons = Array.from(document.querySelectorAll("[data-blog-cat]"));
    const tagButtons = Array.from(document.querySelectorAll("[data-blog-tag]"));
    const emptyState = document.querySelector("[data-blog-empty]");
    let activeCat = "all";
    let activeTag = "all";

    const applyBlogFilters = () => {
      const q = searchInput ? searchInput.value.trim().toLowerCase() : "";
      let shown = 0;
      blogCards.forEach((card) => {
        const cat = (card.getAttribute("data-category") || "").toLowerCase();
        const tags = (card.getAttribute("data-tags") || "").toLowerCase().split(",");
        const hay = (card.textContent || "").toLowerCase();
        const catOk = activeCat === "all" || cat === activeCat;
        const tagOk = activeTag === "all" || tags.includes(activeTag);
        const queryOk = !q || hay.includes(q);
        const visible = catOk && tagOk && queryOk;
        card.style.display = visible ? "" : "none";
        if (visible) shown += 1;
      });
      if (emptyState) {
        emptyState.hidden = shown > 0;
      }
    };

    if (searchInput) {
      searchInput.addEventListener("input", applyBlogFilters);
    }

    catButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCat = (btn.getAttribute("data-blog-cat") || "all").toLowerCase();
        catButtons.forEach((b) => b.classList.toggle("is-active", b === btn));
        applyBlogFilters();
      });
    });

    tagButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = (btn.getAttribute("data-blog-tag") || "all").toLowerCase();
        activeTag = activeTag === chosen && chosen !== "all" ? "all" : chosen;
        tagButtons.forEach((b) => {
          const val = (b.getAttribute("data-blog-tag") || "all").toLowerCase();
          b.classList.toggle("is-active", val === activeTag);
        });
        applyBlogFilters();
      });
    });
  }

  // Optional privacy-conscious analytics hook (zero cookies, disabled unless configured)
  const analyticsMeta = document.querySelector('meta[name="synora-analytics-endpoint"]');
  const analyticsConfig = window.SYNORA_ANALYTICS || (
    analyticsMeta && analyticsMeta.content
      ? { provider: "beacon", endpoint: analyticsMeta.content }
      : null
  );

  function trackEvent(name, props) {
    if (!analyticsConfig) return;
    const payload = {
      event: name,
      path: window.location.pathname,
      referrer: document.referrer ? new URL(document.referrer).hostname : "",
      ...props,
    };
    if (typeof window.plausible === "function") {
      window.plausible(name, { props });
      return;
    }
    if (window.umami && typeof window.umami.track === "function") {
      window.umami.track(name, props);
      return;
    }
    if (analyticsConfig.endpoint && navigator.sendBeacon) {
      try {
        const blob = new Blob([JSON.stringify(payload)], { type: "application/json" });
        navigator.sendBeacon(analyticsConfig.endpoint, blob);
      } catch {
        // Ignore network errors silently
      }
    }
  }

  document.querySelectorAll("[data-analytics-event]").forEach((el) => {
    el.addEventListener("click", () => {
      const eventName = el.getAttribute("data-analytics-event");
      if (!eventName) return;
      trackEvent(eventName, {
        label: (el.getAttribute("data-analytics-label") || el.textContent || "").trim().slice(0, 80),
        target: el.getAttribute("href") || "",
      });
    });
  });
})();

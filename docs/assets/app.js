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
})();

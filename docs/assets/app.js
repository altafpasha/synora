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

  document.querySelectorAll("[data-copy-target], [data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      let text = btn.getAttribute("data-copy-text") || "";
      const selector = btn.getAttribute("data-copy-target");
      if (!text && selector) {
        const el = document.querySelector(selector);
        text = el ? el.textContent.trim() : "";
      }
      if (!text) {
        const wrap = btn.closest(".code-wrap, .code-bar");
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

  const filterInput = document.querySelector("[data-docs-filter]");
  if (filterInput) {
    const cards = Array.from(document.querySelectorAll("[data-doc-card]"));
    filterInput.addEventListener("input", () => {
      const query = filterInput.value.trim().toLowerCase();
      cards.forEach((card) => {
        const haystack = (card.textContent || "").toLowerCase();
        card.style.display = !query || haystack.includes(query) ? "" : "none";
      });
    });
  }
})();

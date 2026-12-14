(function () {
  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function getTheme() {
    try { return localStorage.getItem("cs_theme") === "dark" ? "dark" : "light"; }
    catch (_) { return "light"; }
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "dark" ? "#090b0f" : "#f6f8fb");
    const btn = document.getElementById("themeToggleBtn");
    if (btn) {
      const isDark = theme === "dark";
      btn.setAttribute("aria-pressed", String(isDark));
      btn.innerHTML = isDark
        ? '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg><span>Light</span>'
        : '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg><span>Dark</span>';
    }
  }

  applyTheme(getTheme());

  // Single source of truth for the site tabs. Every page gets this same fixed
  // header nav, so pages never drift apart again.
  const NAV_LINKS = [
    ["/free-scan.html", "Free Scan"],
    ["/scan-scopes.html", "Scan Scopes"],
    ["/tools.html", "Free Tools"],
    ["/download.html", "Download"],
    ["/monitor.html", "Monitoring"],
    ["/about.html", "About"]
  ];

  function canonicalNavHtml() {
    return NAV_LINKS.map(([href, label]) => `<a href="${href}">${label}</a>`).join("");
  }

  function syncActiveTabs() {
    const cur = location.pathname.replace(/\.html$/, "").replace(/\/+$/, "") || "/";
    document.querySelectorAll(".nav-links a, .mobile-nav-drawer a").forEach(a => {
      const href = (a.getAttribute("href") || "").replace(/\.html$/, "").replace(/\/+$/, "") || "/";
      const isMatch = href === cur;
      a.classList.toggle("active-nav", isMatch);
      if (isMatch) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  function mountNavControls() {
    const header = document.querySelector(".site-header");
    const container =
      document.querySelector(".site-header .nav") ||
      document.querySelector("header .actions") ||
      document.querySelector("header .top");
    if (!container) return;

    let rightSlot = container.querySelector(".nav-actions") || container.querySelector(".nav-right");
    if (!rightSlot && container.classList.contains("nav")) {
      rightSlot = document.createElement("div");
      rightSlot.className = "nav-right";
      container.appendChild(rightSlot);
    }

    if (!document.getElementById("themeToggleBtn")) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.id = "themeToggleBtn";
      btn.className = "theme-toggle";
      btn.title = "Switch Light / Dark theme";
      btn.onclick = () => {
        const next = getTheme() === "dark" ? "light" : "dark";
        try { localStorage.setItem("cs_theme", next); } catch (_) {}
        applyTheme(next);
      };
      (rightSlot || container).appendChild(btn);
    }

    const navLinks = container.querySelector(".nav-links");
    if (navLinks) navLinks.innerHTML = canonicalNavHtml();

    if (header && navLinks && !document.getElementById("navMenuBtn")) {
      const menuBtn = document.createElement("button");
      menuBtn.type = "button";
      menuBtn.id = "navMenuBtn";
      menuBtn.className = "nav-menu-btn";
      menuBtn.setAttribute("aria-label", "Toggle navigation menu");
      menuBtn.setAttribute("aria-expanded", "false");
      menuBtn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>';

      const drawer = document.createElement("nav");
      drawer.className = "mobile-nav-drawer";
      drawer.setAttribute("aria-label", "Mobile navigation");
      drawer.innerHTML = navLinks.innerHTML;
      header.appendChild(drawer);

      const closeDrawer = () => {
        drawer.classList.remove("open");
        menuBtn.setAttribute("aria-expanded", "false");
      };
      menuBtn.onclick = () => {
        const open = drawer.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", String(open));
      };
      drawer.querySelectorAll("a").forEach(a => a.addEventListener("click", closeDrawer));
      document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });
      (rightSlot || container).appendChild(menuBtn);
    }

    syncActiveTabs();
    applyTheme(getTheme());
  }

  document.addEventListener("DOMContentLoaded", () => {
    // One motto on every page, so the brand width never shifts the tabs.
    document.querySelectorAll(".site-header .brand small").forEach(el => {
      el.textContent = "STAY AWARE. DEFEND WITH CARE.";
      el.removeAttribute("style");
    });
    document.querySelectorAll(".brand-mark").forEach(mark => {
      mark.innerHTML = '<img src="/cybersoft-shield-logo.svg" alt="Cybersoft Shield logo">';
    });
    document.querySelectorAll(".logo").forEach(mark => {
      mark.innerHTML = '<img src="/cybersoft-shield-logo.svg" alt="Cybersoft Shield" style="width:100%;height:100%;object-fit:contain">';
    });
    let icon = document.querySelector('link[rel="icon"]');
    if (!icon) { icon = document.createElement("link"); icon.rel = "icon"; document.head.appendChild(icon); }
    icon.type = "image/svg+xml";
    icon.href = "/cybersoft-shield-logo.svg";

    mountNavControls();

    const hdr = document.querySelector(".site-header");
    if (hdr) {
      const onScroll = () => hdr.classList.toggle("scrolled", window.scrollY > 8);
      window.addEventListener("scroll", onScroll, { passive: true });
      onScroll();
    }

    const toastEl = document.createElement("div");
    toastEl.className = "cs-toast";
    toastEl.setAttribute("role", "status");
    document.body.appendChild(toastEl);
    let toastTimer = null;
    window.csToast = msg => {
      toastEl.textContent = msg;
      toastEl.classList.add("show");
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => toastEl.classList.remove("show"), 2200);
    };

    document.addEventListener("click", e => {
      const chip = e.target.closest(".copy-chip");
      if (!chip) return;
      const val = chip.getAttribute("data-copy") || "";
      if (val && navigator.clipboard) {
        navigator.clipboard.writeText(val).then(() => window.csToast("Copied to clipboard"));
      }
    });

    new MutationObserver(() => {
      document.querySelectorAll(".notice code").forEach(c => {
        if (c.dataset.copyReady) return;
        c.dataset.copyReady = "1";
        const b = document.createElement("button");
        b.type = "button";
        b.className = "copy-chip";
        b.textContent = "Copy";
        b.setAttribute("data-copy", c.textContent.trim());
        c.insertAdjacentElement("afterend", b);
      });
    }).observe(document.body, { childList: true, subtree: true });
  });
})();

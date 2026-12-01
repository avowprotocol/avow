// Avow website: theme toggle, mobile menu, copy buttons, table-of-contents highlight.
// Everything here is progressive enhancement; pages work without it.
(function () {
  "use strict";
  var root = document.documentElement;

  // Theme toggle (light / dark), remembered per browser only.
  var toggle = document.querySelector(".theme-toggle");
  function currentTheme() {
    var t = root.getAttribute("data-theme");
    if (t) return t;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function label() {
    if (!toggle) return;
    var next = currentTheme() === "dark" ? "light" : "dark";
    toggle.setAttribute("aria-label", "Switch to " + next + " theme");
    toggle.title = "Switch to " + next + " theme";
  }
  if (toggle) {
    toggle.hidden = false;
    label();
    toggle.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("avow-theme", next); } catch (e) {}
      label();
    });
  }

  // Mobile menu
  var navToggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("site-nav");
  if (navToggle && nav) {
    navToggle.hidden = false;
    navToggle.addEventListener("click", function () {
      var open = navToggle.getAttribute("aria-expanded") === "true";
      navToggle.setAttribute("aria-expanded", String(!open));
      if (open) nav.removeAttribute("data-open");
      else nav.setAttribute("data-open", "");
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && nav.hasAttribute("data-open")) {
        nav.removeAttribute("data-open");
        navToggle.setAttribute("aria-expanded", "false");
        navToggle.focus();
      }
    });
  }

  // Copy buttons on captioned code blocks
  if (navigator.clipboard) {
    document.querySelectorAll("figure.code figcaption").forEach(function (cap) {
      var pre = cap.parentElement.querySelector("pre");
      if (!pre) return;
      var b = document.createElement("button");
      b.type = "button";
      b.className = "copy-btn";
      b.textContent = "Copy";
      b.addEventListener("click", function () {
        navigator.clipboard.writeText(pre.innerText).then(function () {
          b.textContent = "Copied";
          setTimeout(function () { b.textContent = "Copy"; }, 1500);
        });
      });
      cap.appendChild(b);
    });
  }

  // Table of contents: open on wide screens, highlight the current section.
  var toc = document.querySelector(".toc");
  if (toc) {
    var det = toc.querySelector("details");
    if (det && window.matchMedia("(min-width: 1000px)").matches) det.open = true;
    var links = Array.prototype.slice.call(toc.querySelectorAll('a[href^="#"]'));
    var map = new Map();
    links.forEach(function (a) {
      var el = document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1)));
      if (el) map.set(el, a);
    });
    if ("IntersectionObserver" in window && map.size) {
      var active = null;
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) {
            if (active) active.classList.remove("active");
            active = map.get(en.target);
            if (active) active.classList.add("active");
          }
        });
      }, { rootMargin: "-80px 0px -70% 0px" });
      map.forEach(function (_, el) { io.observe(el); });
    }
    links.forEach(function (a) {
      a.addEventListener("click", function () {
        if (det && !window.matchMedia("(min-width: 1000px)").matches) det.open = false;
      });
    });
  }
})();

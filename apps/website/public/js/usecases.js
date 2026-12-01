// Use-case filters (sector + direction). Without JavaScript every use case is shown.
(function () {
  "use strict";
  var bar = document.getElementById("filters");
  var list = document.getElementById("uc-list");
  if (!bar || !list) return;
  var items = Array.prototype.slice.call(list.querySelectorAll(".uc"));
  var status = document.getElementById("filter-status");
  var empty = document.getElementById("uc-empty");
  var state = { sector: "", direction: "" };

  var params = new URLSearchParams(location.search);
  if (params.get("sector")) state.sector = params.get("sector");
  if (params.get("direction")) state.direction = params.get("direction");

  function apply(push) {
    var shown = 0;
    items.forEach(function (el) {
      var okS = !state.sector || el.getAttribute("data-sector") === state.sector;
      var okD = !state.direction || (" " + el.getAttribute("data-direction") + " ").indexOf(" " + state.direction + " ") >= 0;
      el.hidden = !(okS && okD);
      if (!el.hidden) shown++;
    });
    bar.querySelectorAll(".chip").forEach(function (c) {
      c.setAttribute("aria-pressed", String(state[c.getAttribute("data-filter")] === c.getAttribute("data-value")));
    });
    if (status) status.textContent = "Showing " + shown + " of " + items.length + " use cases";
    if (empty) empty.hidden = shown !== 0;
    if (push) {
      var p = new URLSearchParams();
      if (state.sector) p.set("sector", state.sector);
      if (state.direction) p.set("direction", state.direction);
      var q = p.toString();
      history.replaceState(null, "", location.pathname + (q ? "?" + q : ""));
    }
  }

  bar.addEventListener("click", function (e) {
    var c = e.target.closest(".chip");
    if (!c) return;
    state[c.getAttribute("data-filter")] = c.getAttribute("data-value");
    apply(true);
  });
  var reset = document.getElementById("uc-reset");
  if (reset) reset.addEventListener("click", function () { state.sector = ""; state.direction = ""; apply(true); });

  bar.hidden = false;
  apply(false);
  // If the page was opened at a specific use case, make sure it is visible.
  if (location.hash) {
    var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (target && target.hidden) { state.sector = ""; state.direction = ""; apply(true); target.scrollIntoView(); }
  }
})();

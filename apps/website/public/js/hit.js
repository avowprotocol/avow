// Anonymous page count. No cookies, no storage, no IDs. Skipped when the browser
// sends Do Not Track or Global Privacy Control. See /privacy/.
(function () {
  try {
    var n = navigator;
    if (n.doNotTrack === "1" || window.doNotTrack === "1" || n.globalPrivacyControl) return;
    if (!n.sendBeacon) return;
    n.sendBeacon(
      "/api/v1/hit",
      JSON.stringify({ path: location.pathname, ref: document.referrer, lang: (n.language || "").slice(0, 2) })
    );
  } catch (e) {}
})();

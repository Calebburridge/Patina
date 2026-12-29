// Runs before first paint, so a dark-theme user never sees a white flash.
(function () {
  var t = null;
  try { t = localStorage.getItem("patina.theme"); } catch (e) { /* private window */ }
  if (t !== "light" && t !== "dark") t = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = t;
})();

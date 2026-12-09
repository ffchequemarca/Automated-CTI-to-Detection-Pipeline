/* Apply the saved theme before first paint. External file: CSP script-src 'self'. */
(function () {
  "use strict";
  try {
    if (localStorage.getItem("cti-theme") === "light") {
      document.documentElement.setAttribute("data-theme", "light");
    }
  } catch (error) {
    /* localStorage can be unavailable; the dark theme stays. */
  }
})();

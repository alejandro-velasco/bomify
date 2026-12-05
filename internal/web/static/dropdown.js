// Dropdowns: a findings page's filter dropdowns are <details>, which stay
// open until their summary is clicked again. This closes one when the
// page is clicked outside it, or Escape is pressed, as a select does, and
// keeps only one open at a time. Without it, they still work.
(function () {
  "use strict";

  function closeAll(except) {
    var open = document.querySelectorAll("details.dropdown[open]");
    for (var i = 0; i < open.length; i++) {
      if (open[i] !== except) {
        open[i].open = false;
      }
    }
  }

  document.addEventListener("click", function (event) {
    var inside = event.target.closest ? event.target.closest("details.dropdown") : null;
    closeAll(inside);
  });

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") {
      return;
    }
    var open = document.querySelector("details.dropdown[open]");
    if (open) {
      open.open = false;
      open.querySelector("summary").focus();
    }
  });
})();

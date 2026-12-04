// Copy buttons: each copies the command in its data-copy attribute to
// the clipboard. They're hidden in the page, and shown here, so a browser
// running no scripts shows only the command, to select.
(function () {
  "use strict";

  // How long a button shows it copied.
  var copiedFor = 2000;

  // copy writes text to the clipboard: through the Clipboard API where
  // the page is a secure context (https, or localhost), and otherwise,
  // as over plain http, where that API is missing, by selecting it in a
  // textarea.
  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.className = "offscreen";
      document.body.appendChild(area);
      area.select();
      var copied = false;
      try {
        copied = document.execCommand("copy");
      } catch (error) {
        copied = false;
      }
      document.body.removeChild(area);
      if (copied) {
        resolve();
      } else {
        reject(new Error("copy failed"));
      }
    });
  }

  // announce tells a screen reader what happened.
  function announce(message) {
    var status = document.getElementById("copy-status");
    if (status) {
      status.textContent = message;
    }
  }

  function setUp(button) {
    var timer = null;
    button.hidden = false;
    button.addEventListener("click", function () {
      copy(button.dataset.copy).then(
        function () {
          button.classList.add("copied");
          button.title = "Copied";
          announce("Copied the command");
          clearTimeout(timer);
          timer = setTimeout(function () {
            button.classList.remove("copied");
            button.title = "Copy to the clipboard";
          }, copiedFor);
        },
        function () {
          button.title = "Couldn't copy: select the command instead";
          announce("Couldn't copy the command: select it instead");
        }
      );
    });
  }

  document.querySelectorAll("button.copy").forEach(setUp);
})();

/*
 * root_ui.js -- clean one-button UI: IP address and
 * Jailbreak -> Jailbreaking -> Done.
 */
(function () {
  "use strict";

  function init() {
    var btn = document.getElementById("jb");
    if (!btn) return;

    function setState(label, cls) {
      btn.textContent = label;
      btn.className = cls || "";
    }

    btn.addEventListener("click", function () {
      if (btn.disabled) return;
      btn.disabled = true;
      setState("Jailbreaking", "busy");

      /* Let the WebView paint the busy state before the synchronous chain. */
      setTimeout(function () {
        var ok = false;
        try {
          if (!window.PSP_ROOT_ADB || typeof window.PSP_ROOT_ADB.run !== "function") {
            throw new Error("root_adb.js not loaded");
          }
          var res = window.PSP_ROOT_ADB.run();
          /* run() has early bare `return;` paths (bad offsets, no prims,
           * missing payload...). Undefined is a failure, not success:
           * only an explicit shellOk result may show "Done". */
          if (!res || res.err || !res.shellOk) {
            throw new Error((res && (res.err || res.details)) || "run failed");
          }
          ok = true;
        } catch (e) {
          ok = false;
        }

        if (!ok) {
          btn.disabled = false;
          setState("Jailbreak", "");
          return;
        }

        /* RootAdb takes a few seconds to finish its boot and start adbd. */
        setTimeout(function () {
          setState("Done", "done");
          setTimeout(function () {
            try { window.close(); } catch (e) {}
          }, 1200);
          /* If the launcher never came to the foreground, allow a retry. */
          setTimeout(function () {
            if (document.visibilityState === "visible") {
              btn.disabled = false;
              setState("Jailbreak", "");
            }
          }, 25000);
        }, 4500);
      }, 80);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

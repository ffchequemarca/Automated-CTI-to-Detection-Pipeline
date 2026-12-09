/* UI behaviour (Doc F). Loaded from /static only: CSP script-src 'self', no eval, no inline handlers. */
(function () {
  "use strict";

  var RESTRICTED_TLP = ["TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"];

  /* XOR file/text: inputs of the hidden source panel are disabled so they are not submitted. */
  function syncSourcePanels(form) {
    var selected = form.querySelector("input[name='source_mode']:checked");
    var mode = selected ? selected.value : "file";
    form.querySelectorAll(".source-panel").forEach(function (panel) {
      var active = panel.classList.contains(mode);
      panel.querySelectorAll("input, textarea").forEach(function (field) {
        field.disabled = !active;
      });
    });
  }

  function initSourceForms(root) {
    root.querySelectorAll("form.source-form").forEach(function (form) {
      syncSourcePanels(form);
      form.addEventListener("change", function (event) {
        if (event.target && event.target.name === "source_mode") {
          syncSourcePanels(form);
        }
      });
    });
  }

  /* TLP gate (QA-21): AMBER/AMBER+STRICT/RED with llm_mode=external needs explicit confirmation. */
  function needsTlpConfirmation(form) {
    if (form.dataset.llmMode !== "external") {
      return false;
    }
    var tlp = form.querySelector("[name='tlp']");
    var confirmField = form.querySelector("[name='confirm_external_llm']");
    return RESTRICTED_TLP.indexOf(tlp ? tlp.value : "") !== -1 &&
      !(confirmField && confirmField.value === "true");
  }

  document.addEventListener("htmx:confirm", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.hasAttribute("data-tlp-gate")) {
      return;
    }
    if (!needsTlpConfirmation(form)) {
      return;
    }
    event.preventDefault();
    var dialog = document.getElementById("tlp-dialog");
    var confirmField = form.querySelector("[name='confirm_external_llm']");
    if (!dialog || !confirmField) {
      return;
    }
    var label = dialog.querySelector("[data-tlp-label]");
    if (label) {
      label.textContent = form.querySelector("[name='tlp']").value;
    }
    dialog.returnValue = "";
    dialog.addEventListener("close", function onClose() {
      dialog.removeEventListener("close", onClose);
      if (dialog.returnValue === "confirm") {
        confirmField.value = "true";
        event.detail.issueRequest(true);
      }
    });
    dialog.showModal();
  });

  document.addEventListener("htmx:afterRequest", function (event) {
    var form = event.target;
    if (form instanceof HTMLFormElement && form.hasAttribute("data-tlp-gate")) {
      var confirmField = form.querySelector("[name='confirm_external_llm']");
      if (confirmField) {
        confirmField.value = "false";
      }
    }
  });

  /* Safe IoC copy: values travel in data-copy and go to the clipboard as plain text. */
  document.addEventListener("click", function (event) {
    var button = event.target.closest ? event.target.closest("[data-copy]") : null;
    if (!button) {
      return;
    }
    event.preventDefault();
    var original = button.dataset.label || button.textContent;
    button.dataset.label = original;
    var done = function (text) {
      button.textContent = text;
      window.setTimeout(function () { button.textContent = original; }, 1500);
    };
    if (!navigator.clipboard) {
      done("Sin portapapeles");
      return;
    }
    navigator.clipboard.writeText(button.dataset.copy).then(
      function () { done("Copiado"); },
      function () { done("Error"); }
    );
  });

  /* Client-side filter for the current page (history rows or IoC rows). */
  document.addEventListener("input", function (event) {
    var input = event.target;
    if (!input.dataset || !input.dataset.filterTarget) {
      return;
    }
    var root = document.querySelector(input.dataset.filterTarget);
    if (!root) {
      return;
    }
    var query = input.value.trim().toLowerCase();
    var rows = root.querySelectorAll("tbody tr");
    if (!rows.length) {
      rows = root.querySelectorAll(".ioc-row:not(.ioc-header)");
    }
    rows.forEach(function (row) {
      row.hidden = query !== "" && row.textContent.toLowerCase().indexOf(query) === -1;
    });
  });

  function tlpDotClass(value) {
    if (value === "TLP:GREEN") {
      return "tlp-green";
    }
    if (value.indexOf("AMBER") !== -1) {
      return "tlp-amber";
    }
    if (value === "TLP:RED") {
      return "tlp-red";
    }
    return "";
  }

  function syncTlpDot(select) {
    var dot = select.parentElement && select.parentElement.querySelector("[data-tlp-dot]");
    if (!dot) {
      return;
    }
    dot.className = "tlp-dot " + tlpDotClass(select.value);
  }

  function showDroppedFile(zone, file) {
    zone.classList.add("has-file");
    var strong = zone.querySelector(".drop-copy strong");
    var small = zone.querySelector(".drop-copy small");
    if (strong) {
      strong.textContent = file.name;
    }
    if (small) {
      small.textContent = Math.max(1, Math.round(file.size / 1024)) + " KB · listo para analizar";
    }
    var browse = zone.querySelector(".browse-label");
    if (browse) {
      browse.textContent = "Cambiar";
    }
  }

  /* Drop a report onto the file zone. Listeners stay in this file (no inline handlers). */
  function initDropzones(root) {
    root.querySelectorAll(".dropzone").forEach(function (zone) {
      var input = zone.querySelector("input[type='file']");
      if (!input) {
        return;
      }
      ["dragenter", "dragover"].forEach(function (type) {
        zone.addEventListener(type, function (event) {
          event.preventDefault();
          zone.classList.add("dragover");
        });
      });
      zone.addEventListener("dragleave", function () {
        zone.classList.remove("dragover");
      });
      zone.addEventListener("drop", function (event) {
        event.preventDefault();
        zone.classList.remove("dragover");
        var files = event.dataTransfer && event.dataTransfer.files;
        if (!files || !files.length || input.disabled) {
          return;
        }
        input.files = files;
        showDroppedFile(zone, files[0]);
      });
      input.addEventListener("change", function () {
        if (input.files && input.files[0]) {
          showDroppedFile(zone, input.files[0]);
        }
      });
    });
  }

  /*
   * HITL editor: Ctrl/Cmd+Enter submits through the Revalidar button (PATCH content only).
   * click() rather than requestSubmit(): HTMX only records the submitter on click/focusin.
   */
  document.addEventListener("keydown", function (event) {
    var area = event.target;
    if (!(area instanceof HTMLTextAreaElement) || !area.classList.contains("code") || area.readOnly) {
      return;
    }
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      var revalidate = area.form && area.form.querySelector("button[value='revalidate']");
      if (revalidate && !revalidate.disabled) {
        event.preventDefault();
        revalidate.click();
      }
    }
  });

  /*
   * Progress and export screens listen with the native EventSource (HU-13B).
   * HTMX only repaints the fragment named by data-job-target. One stream per page.
   */
  var JOB_EVENT_NAMES = ["stage_update", "review_ready", "export_ready", "job_error"];
  var TERMINAL_JOB_EVENTS = ["review_ready", "export_ready", "job_error"];
  var liveSource = null;
  var liveUrl = null;

  function closeJobEvents() {
    if (liveSource) {
      liveSource.close();
      liveSource = null;
      liveUrl = null;
    }
  }

  function refreshJobFragment(node) {
    var url = node.getAttribute("data-job-refresh");
    var target = node.getAttribute("data-job-target");
    if (url && target && window.htmx) {
      window.htmx.ajax("GET", url, { target: target, swap: "outerHTML" });
    }
  }

  function syncJobEvents() {
    var node = document.querySelector("[data-job-events]");
    if (!node) {
      closeJobEvents();
      return;
    }
    var url = node.getAttribute("data-job-events");
    if (!url || (liveSource && liveUrl === url)) {
      return;
    }
    closeJobEvents();
    var source = new EventSource(url);
    liveSource = source;
    liveUrl = url;
    JOB_EVENT_NAMES.forEach(function (name) {
      source.addEventListener(name, function () {
        var current = document.querySelector("[data-job-events]");
        if (current) {
          refreshJobFragment(current);
        }
        if (TERMINAL_JOB_EVENTS.indexOf(name) !== -1) {
          closeJobEvents();
        }
      });
    });
  }

  function applyTheme(theme) {
    var light = theme === "light";
    if (light) {
      document.documentElement.setAttribute("data-theme", "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    try {
      localStorage.setItem("cti-theme", light ? "light" : "dark");
    } catch (error) {
      /* Ignore storage failures; the toggle still applies for this page. */
    }
    var button = document.querySelector("[data-theme-toggle]");
    if (button) {
      button.textContent = light ? "Tema oscuro" : "Tema claro";
      button.setAttribute("aria-pressed", light ? "true" : "false");
    }
  }

  function initThemeToggle() {
    var button = document.querySelector("[data-theme-toggle]");
    if (!button) {
      return;
    }
    applyTheme(document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark");
    button.addEventListener("click", function () {
      var light = document.documentElement.getAttribute("data-theme") === "light";
      applyTheme(light ? "dark" : "light");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSourceForms(document);
    initDropzones(document);
    initThemeToggle();
    document.querySelectorAll("select[name='tlp']").forEach(function (select) {
      syncTlpDot(select);
      select.addEventListener("change", function () { syncTlpDot(select); });
    });
    syncJobEvents();
  });
  document.addEventListener("htmx:afterSwap", syncJobEvents);
})();

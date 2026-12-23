/* Intercept file uploads, drops, and pastes before the page can send bytes. */
(function () {
  const ALLOW = new WeakSet();
  const MAX_BYTES = 512 * 1024;
  let replaying = false;

  function host() {
    return location.hostname;
  }

  function covered() {
    return typeof rabbitdlpSiteClass === "function" && rabbitdlpSiteClass(host());
  }

  function extensionOf(name) {
    const match = String(name || "").toLowerCase().match(/(\.[a-z0-9]{1,16})$/);
    return match ? match[1] : "";
  }

  function bytesToB64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  async function classifyBytes(buffer, action, extension) {
    const slice = buffer.byteLength > MAX_BYTES ? buffer.slice(0, MAX_BYTES + 1) : buffer;
    return chrome.runtime.sendMessage({
      type: "classify",
      site: host(),
      action: action,
      extension: extension,
      content_b64: bytesToB64(slice),
    });
  }

  async function classifyFile(file, action) {
    const buffer = await file.arrayBuffer();
    return classifyBytes(buffer, action, extensionOf(file.name));
  }

  async function allAllowed(files, action) {
    for (const file of files) {
      const verdict = await classifyFile(file, action);
      if (!verdict || verdict.allow === false) return false;
    }
    return true;
  }

  document.addEventListener(
    "change",
    function (event) {
      const input = event.target;
      if (replaying || !covered() || !(input instanceof HTMLInputElement) || input.type !== "file") return;
      if (ALLOW.has(input)) {
        ALLOW.delete(input);
        return;
      }
      if (!input.files || !input.files.length) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      const files = Array.from(input.files);
      allAllowed(files, "upload").then(function (ok) {
        if (ok) {
          ALLOW.add(input);
          replaying = true;
          input.dispatchEvent(new Event("change", { bubbles: true }));
          replaying = false;
        } else {
          input.value = "";
        }
      });
    },
    true
  );

  document.addEventListener(
    "drop",
    function (event) {
      if (replaying || !covered() || !event.dataTransfer || !event.dataTransfer.files.length) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      const files = Array.from(event.dataTransfer.files);
      const target = event.target;
      const transfer = event.dataTransfer;
      allAllowed(files, "upload").then(function (ok) {
        if (!ok) return;
        replaying = true;
        target.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: transfer }));
        replaying = false;
      });
    },
    true
  );

  document.addEventListener(
    "paste",
    function (event) {
      if (replaying || !covered() || !event.clipboardData) return;
      const files = Array.from(event.clipboardData.files || []);
      const text = event.clipboardData.getData("text/plain") || "";
      if (!files.length && !text) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      const target = event.target;
      const clipboard = event.clipboardData;
      (async function () {
        if (files.length) {
          const ok = await allAllowed(files, "paste");
          if (!ok) return;
        } else {
          const encoded = new TextEncoder().encode(text);
          const verdict = await classifyBytes(encoded.buffer, "paste", ".txt");
          if (!verdict || verdict.allow === false) return;
        }
        replaying = true;
        target.dispatchEvent(new ClipboardEvent("paste", {
          bubbles: true,
          cancelable: true,
          clipboardData: clipboard,
        }));
        replaying = false;
      })();
    },
    true
  );
})();

/* Native messaging bridge. Content is sent to the local host only. */
const HOST = "com.rabbitdlp.browser";

function classify(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(HOST, payload, (response) => {
      if (chrome.runtime.lastError || !response) {
        resolve({
          allow: false,
          disposition: "blocked",
          error_code: "NATIVE_HOST_UNAVAILABLE",
          failClosed: true,
        });
        return;
      }
      resolve(response);
    });
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "classify") {
    sendResponse({ allow: true });
    return false;
  }
  classify({
    type: "classify",
    site: message.site,
    action: message.action,
    extension: message.extension || "",
    content_b64: message.content_b64,
  }).then(sendResponse);
  return true;
});

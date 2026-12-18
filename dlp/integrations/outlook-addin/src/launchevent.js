/* RabbitDLP Outlook add-in: OnMessageSend calls the classification API.
 * The handler never writes the subject, body, recipients, or attachment names
 * into an event. The classification service records the redacted decision.
 */
(function (root) {
  "use strict";

  var DEFAULT_CLASSIFY_URL = "https://localhost:8787";

  function classifyBaseUrl() {
    if (root.RABBITDLP_CLASSIFY_URL) {
      return String(root.RABBITDLP_CLASSIFY_URL).replace(/\/$/, "");
    }
    if (typeof process !== "undefined" && process.env && process.env.RABBITDLP_CLASSIFY_URL) {
      return String(process.env.RABBITDLP_CLASSIFY_URL).replace(/\/$/, "");
    }
    return DEFAULT_CLASSIFY_URL;
  }

  function readAsync(target, method) {
    return new Promise(function (resolve, reject) {
      if (!target || typeof target[method] !== "function") {
        resolve("");
        return;
      }
      target[method](function (result) {
        if (result && result.status === "failed") {
          reject(new Error(result.error && result.error.code ? result.error.code : "READ_FAILED"));
          return;
        }
        resolve(result && result.value != null ? result.value : "");
      });
    });
  }

  function collectAttachments(item) {
    return new Promise(function (resolve, reject) {
      if (!item || typeof item.getAttachmentsAsync !== "function") {
        resolve([]);
        return;
      }
      item.getAttachmentsAsync(function (result) {
        if (result && result.status === "failed") {
          reject(new Error("ATTACHMENT_LIST_FAILED"));
          return;
        }
        var list = (result && result.value) || [];
        if (!list.length) {
          resolve([]);
          return;
        }
        var pending = list.length;
        var collected = [];
        list.forEach(function (attachment, index) {
          if (typeof item.getAttachmentContentAsync !== "function") {
            collected[index] = { content: "" };
            pending -= 1;
            if (!pending) {
              resolve(collected.filter(Boolean));
            }
            return;
          }
          item.getAttachmentContentAsync(attachment.id, function (contentResult) {
            var content = "";
            if (contentResult && contentResult.status !== "failed" && contentResult.value) {
              content = contentResult.value.content || "";
            }
            collected[index] = { content: content };
            pending -= 1;
            if (!pending) {
              resolve(collected.filter(Boolean));
            }
          });
        });
      });
    });
  }

  function collectMessage(item) {
    var bodyTarget = item && item.body ? item.body : null;
    var subjectTarget = item && item.subject ? item.subject : null;
    return Promise.all([
      readAsync(subjectTarget, "getAsync"),
      bodyTarget && typeof bodyTarget.getAsync === "function"
        ? new Promise(function (resolve, reject) {
            bodyTarget.getAsync("text", function (result) {
              if (result && result.status === "failed") {
                reject(new Error("BODY_READ_FAILED"));
                return;
              }
              resolve(result && result.value != null ? result.value : "");
            });
          })
        : Promise.resolve(""),
      collectAttachments(item),
    ]).then(function (parts) {
      return { subject: parts[0], body: parts[1], attachments: parts[2] };
    });
  }

  function postDecision(message, fetchImpl, baseUrl) {
    var fetcher = fetchImpl || root.fetch;
    if (typeof fetcher !== "function") {
      return Promise.reject(new Error("FETCH_UNAVAILABLE"));
    }
    return fetcher(baseUrl + "/v1/outlook/on-message-send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(message),
    }).then(function (response) {
      if (!response.ok) {
        throw new Error("CLASSIFY_HTTP_" + response.status);
      }
      return response.json();
    });
  }

  function completeEvent(event, decision) {
    var allow = !!(decision && decision.allow);
    var payload = { allowEvent: allow };
    if (!allow) {
      payload.errorMessage =
        (decision && decision.error_message) ||
        "RabbitDLP blocked this message because it looks like it contains a credential.";
    }
    event.completed(payload);
  }

  function onMessageSendHandler(event, deps) {
    deps = deps || {};
    var item =
      (deps.item) ||
      (root.Office && Office.context && Office.context.mailbox && Office.context.mailbox.item);
    var fetchImpl = deps.fetch || root.fetch;
    var baseUrl = deps.classifyUrl || classifyBaseUrl();
    return collectMessage(item)
      .then(function (message) {
        return postDecision(message, fetchImpl, baseUrl);
      })
      .then(function (decision) {
        completeEvent(event, decision);
        return decision;
      })
      .catch(function () {
        // Fail closed: a send that could not be classified is not delivered.
        completeEvent(event, {
          allow: false,
          error_message: "RabbitDLP could not classify this message, so it was not sent.",
        });
        return { allow: false, outcome: null, error_code: "CLASSIFY_UNAVAILABLE" };
      });
  }

  var api = {
    classifyBaseUrl: classifyBaseUrl,
    collectMessage: collectMessage,
    postDecision: postDecision,
    onMessageSendHandler: onMessageSendHandler,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.RabbitDLPOutlook = api;

  if (root.Office && Office.actions && typeof Office.actions.associate === "function") {
    Office.actions.associate("onMessageSendHandler", function (event) {
      onMessageSendHandler(event);
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this);

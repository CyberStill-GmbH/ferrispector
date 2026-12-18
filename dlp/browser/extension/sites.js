/* Host-only site classes. Paths never leave this script. */
(function (root) {
  const HOSTS = {
    "web.whatsapp.com": "whatsapp_web",
    "web.telegram.org": "telegram_web",
    "drive.google.com": "drive",
    "dropbox.com": "dropbox",
    "www.dropbox.com": "dropbox",
  };

  function siteClass(hostname) {
    const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
    if (HOSTS[host]) return HOSTS[host];
    if (host.endsWith(".dropbox.com")) return "dropbox";
    return null;
  }

  root.rabbitdlpSiteClass = siteClass;
})(typeof globalThis !== "undefined" ? globalThis : this);

(function () {
  function fallbackText(val, defaultVal) {
    return (val !== null && val !== undefined && val !== "") ? val : defaultVal;
  }

  function escapeHtml(value) {
    var str = fallbackText(value, "");
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function create(options) {
    var opts = options || {};
    var backdrop = opts.backdrop;
    var titleEl = opts.titleEl;
    var subtitleEl = opts.subtitleEl;
    var bodyEl = opts.bodyEl;
    var closeBtn = opts.closeBtn;
    var apiBase = opts.apiBase || "/api/cve/__CVE__/overview";
    var getBearerToken = opts.getBearerToken || function () { return ""; };
    var cache = opts.cache || window.NexusVCache;

    function openShell(cveId) {
      if (!backdrop) return;
      titleEl.textContent = cveId;
      subtitleEl.textContent = "Loading overview & intelligence details...";
      bodyEl.innerHTML = "<p class=\"placeholder-text\">Fetching CVE overview...</p>";
      backdrop.style.display = "flex";
    }

    function close() {
      if (backdrop) backdrop.style.display = "none";
    }

    function render(payload) {
      var ov = payload.overview || {};
      var products = payload.affected_products || [];
      var metrics = payload.metrics || [];
      var kev = payload.kev_advisory || null;
      var related = payload.related_by_cwe || [];

      titleEl.textContent = ov.cve_id || titleEl.textContent;
      subtitleEl.textContent =
        "Status: " + fallbackText(ov.vuln_status, "N/A") +
        " • Published: " + String(fallbackText(ov.published, "N/A")).slice(0, 19) +
        " • Modified: " + String(fallbackText(ov.last_modified, "N/A")).slice(0, 19);

      var kvItems = [
        ["CVSS Score", fallbackText(ov.score, "N/A"), false],
        ["Severity", fallbackText(ov.severity, "N/A"), false],
        ["CVSS Version", fallbackText(ov.cvss_version, "N/A"), false],
        ["Access Vector", fallbackText(ov.access_vector, "N/A"), false],
        ["Exploitability", fallbackText(ov.exploitability_score, "N/A"), false],
        ["Impact", fallbackText(ov.impact_score, "N/A"), false],
        ["Weaknesses", fallbackText(ov.weaknesses, "N/A"), false],
        ["Source", fallbackText(ov.source_identifier, "N/A"), true]
      ];

      var html = "<div class=\"modal-kv-grid\">";
      kvItems.forEach(function (item) {
        var valClass = item[2] ? "modal-kv-val modal-kv-scroll" : "modal-kv-val";
        html +=
          "<div class=\"modal-kv-tile\">" +
            "<span class=\"stat-label\">" + escapeHtml(item[0]) + "</span>" +
            "<strong class=\"" + valClass + "\" title=\"" + escapeHtml(item[1]) + "\">" + escapeHtml(item[1]) + "</strong>" +
          "</div>";
      });
      html += "</div>";

      if (ov.cvss_vector) {
        html += "<div class=\"modal-block\"><h3>Vector String</h3><code class=\"vector-code\">" + escapeHtml(ov.cvss_vector) + "</code></div>";
      }

      html += "<div class=\"modal-block\"><h3>Description</h3><p>" + escapeHtml(fallbackText(ov.description, "No description available.")) + "</p></div>";

      if (kev) {
        html +=
          "<div class=\"modal-block kev-callout\">" +
            "<h3>CISA KEV Advisory</h3>" +
            "<p><strong>" + escapeHtml(fallbackText(kev.cisa_vulnerability_name, "Known Exploited Vulnerability")) + "</strong> (Added: " + escapeHtml(fallbackText(kev.cisa_kev_date, "")) + ")</p>" +
            "<p>Required Action: " + escapeHtml(fallbackText(kev.cisa_action, "See CISA KEV catalog.")) + "</p>" +
          "</div>";
      }

      html += "<div class=\"modal-block\"><h3>Metrics Breakdown (" + metrics.length + ")</h3>";
      if (metrics.length === 0) {
        html += "<p class=\"muted\">No additional metric entries recorded.</p>";
      } else {
        html += "<ul class=\"modal-list\">";
        metrics.slice(0, 8).forEach(function (m) {
          html +=
            "<li>" +
              "<strong>" + escapeHtml(fallbackText(m.metric_type, "")) + "</strong> (" + escapeHtml(fallbackText(m.metric_role_or_type, "")) + "): " +
              "Score " + escapeHtml(fallbackText(m.base_score, "N/A")) + " / " + escapeHtml(fallbackText(m.severity, "N/A")) +
              " — " + escapeHtml(fallbackText(m.source, "")) +
            "</li>";
        });
        html += "</ul>";
      }
      html += "</div>";

      html += "<div class=\"modal-block\"><h3>Affected Products (" + products.length + ")</h3>";
      if (products.length === 0) {
        html += "<p class=\"muted\">No CPE product entries recorded.</p>";
      } else {
        html += "<ul class=\"modal-list\">";
        products.slice(0, 12).forEach(function (p) {
          var vp = [p.vendor, p.product].filter(Boolean).join(":") || p.cpe_string;
          var bounds = [
            p.version_start ? "from " + p.version_start : "",
            p.version_end ? "to " + p.version_end : ""
          ].filter(Boolean).join(" ");
          html +=
            "<li>" +
              "<strong>" + escapeHtml(vp) + "</strong> " +
              (bounds ? "<em>(" + escapeHtml(bounds) + ")</em> " : "") +
              "<span class=\"muted\">[" + escapeHtml(fallbackText(p.cpe_string, "")) + "]</span>" +
            "</li>";
        });
        if (products.length > 12) {
          html += "<li class=\"muted\">...and " + (products.length - 12) + " more entries.</li>";
        }
        html += "</ul>";
      }
      html += "</div>";

      if (related.length > 0) {
        html += "<div class=\"modal-block\"><h3>Related CVEs (Same CWE)</h3><div class=\"related-chips\">";
        related.forEach(function (rel) {
          var rId = escapeHtml(rel.cve_id || "");
          html += "<button type=\"button\" class=\"cve-link-btn related-cve-btn\" data-cve-id=\"" + rId + "\">" + rId + "</button>";
        });
        html += "</div></div>";
      }

      bodyEl.innerHTML = html;
    }

    async function open(cveId) {
      if (!cveId) return;
      var cacheKey = "overview:" + cveId;
      var cachedOverview = cache ? cache.get(cacheKey, true) : null;

      openShell(cveId);
      if (cachedOverview) {
        render(cachedOverview);
        return;
      }

      try {
        var fetcher = async function () {
          var headers = {};
          var token = getBearerToken();
          if (token) headers["Authorization"] = "Bearer " + token;
          var url = apiBase.replace("__CVE__", encodeURIComponent(cveId));
          var resp = await fetch(url, { headers: headers });
          var json = await resp.json();
          if (!resp.ok || !json.ok) {
            throw new Error(json.error || "Unable to load CVE overview.");
          }
          return json;
        };

        var data = cache
          ? await cache.fetchJson(cacheKey, cache.TTL.overview, fetcher, { forceRefresh: false, useSession: true })
          : await fetcher();
        render(data);
      } catch (err) {
        console.error("[Nexus-V] Failed to load CVE overview for " + cveId + ":", err);
        bodyEl.innerHTML = "<div class=\"alert alert-error\">" + escapeHtml(err.message || err) + "</div>";
      }
    }

    if (closeBtn) closeBtn.addEventListener("click", close);
    if (backdrop) {
      backdrop.addEventListener("click", function (ev) {
        if (ev.target === backdrop) close();
      });
    }
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && backdrop && backdrop.style.display !== "none") {
        close();
      }
    });

    return { open: open, close: close };
  }

  window.NexusVCveModal = { create: create };
})();
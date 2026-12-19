(function () {
  var vizSelect = document.getElementById("viz-select");
  var windowSelect = document.getElementById("window-select");
  var graphTypeSelect = document.getElementById("graph-type-select");
  var smoothInput = document.getElementById("smooth-input");
  var loadBtn = document.getElementById("load-graph-btn");
  var resetBtn = document.getElementById("reset-overrides-btn");
  var chartTitle = document.getElementById("chart-title");
  var chartStatus = document.getElementById("chart-status");
  var graphStage = document.getElementById("graph-stage");

  var pageSizeSelect = document.getElementById("page-size-select");
  var prevPageBtn = document.getElementById("prev-page-btn");
  var nextPageBtn = document.getElementById("next-page-btn");
  var pageInfoLabel = document.getElementById("page-info-label");
  var cveTotalBadge = document.getElementById("cve-total-badge");
  var cveTableBody = document.getElementById("cve-table-body");
  var cveTableContext = document.getElementById("cve-table-context");
  var activeFilterBar = document.getElementById("active-filter-bar");
  var activeFilterLabel = document.getElementById("active-filter-label");
  var clearFilterBtn = document.getElementById("clear-chart-filter-btn");

  var cache = window.NexusVCache;

  var appConfig = {};
  try {
    var cfgEl = document.getElementById("nexusv-config-data");
    appConfig = cfgEl ? JSON.parse(cfgEl.textContent || "{}") : {};
  } catch (e) {
    console.error("[Nexus-V] Failed to parse config JSON:", e);
    appConfig = {};
  }

  var bearerToken = appConfig.bearerToken || "";
  var apiGraphUrl = appConfig.apiGraphUrl || "/api/graph";
  var apiRecordsUrl = appConfig.apiRecordsUrl || "/api/graph/cves";
  var apiCveDetailBase = appConfig.apiCveDetailBase || "/api/cve/__CVE__/overview";

  var modal = window.NexusVCveModal.create({
    backdrop: document.getElementById("cve-modal-backdrop"),
    titleEl: document.getElementById("cve-modal-title"),
    subtitleEl: document.getElementById("cve-modal-subtitle"),
    bodyEl: document.getElementById("cve-modal-body"),
    closeBtn: document.getElementById("close-cve-modal-btn"),
    apiBase: apiCveDetailBase,
    getBearerToken: function () { return bearerToken; },
    cache: cache
  });

  var currentPage = 1;
  var totalPages = 1;
  var chartFilter = null;

  function fallbackText(val, defaultVal) {
    return (val !== null && val !== undefined && val !== "") ? val : defaultVal;
  }

  function authHeaders() {
    var h = { "Content-Type": "application/json" };
    if (bearerToken) h["Authorization"] = "Bearer " + bearerToken;
    return h;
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

  function parseFigureSpec(graphPayload) {
    if (!graphPayload || typeof graphPayload !== "object") return null;
    var candidate = graphPayload.figure || graphPayload.chart || graphPayload.plotly || graphPayload.data;
    if (typeof candidate === "string") {
      try {
        return JSON.parse(candidate);
      } catch (e) {
        console.error("[Nexus-V] Failed to parse figure JSON string:", e);
        return null;
      }
    }
    if (candidate && typeof candidate === "object" && Array.isArray(candidate.data)) {
      return candidate;
    }
    if (typeof graphPayload.figure_json === "string") {
      try {
        return JSON.parse(graphPayload.figure_json);
      } catch (e) {
        console.error("[Nexus-V] Failed to parse figure_json string:", e);
        return null;
      }
    }
    return null;
  }

  function applyChartPointFilter(pt) {
    if (!pt) return;
    var nextFilter = Object.assign({}, chartFilter || {});
    var label = pt.label || pt.x || "";
    var traceName = (pt.fullData && pt.fullData.name) ? String(pt.fullData.name) : "";

    if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(String(label).toUpperCase()) !== -1) {
      nextFilter.severity = String(label).toUpperCase();
    } else if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(traceName.toUpperCase()) !== -1) {
      nextFilter.severity = traceName.toUpperCase();
    }

    if (typeof label === "string" && /^\d+\.\d+\s*-\s*\d+\.\d+/.test(label)) {
      nextFilter.score_bucket = label.replace(/\s*\([^)]+\)\s*$/, "").trim();
    }

    if (String(vizSelect.value || "").indexOf("kev") !== -1) {
      nextFilter.kev_only = true;
    }

    if (Object.keys(nextFilter).length > 0) {
      chartFilter = nextFilter;
      currentPage = 1;
      updateFilterBar();
      loadGraphCves(false);
    }
  }

  function updateFilterBar() {
    if (!chartFilter || Object.keys(chartFilter).length === 0) {
      activeFilterBar.style.display = "none";
      activeFilterLabel.textContent = "";
      return;
    }
    var parts = [];
    if (chartFilter.severity) parts.push("Severity: " + chartFilter.severity);
    if (chartFilter.score_bucket) parts.push("Score Range: " + chartFilter.score_bucket);
    if (chartFilter.kev_only) parts.push("CISA KEV Only");
    activeFilterLabel.textContent = "Filtered by chart click: " + parts.join(" • ");
    activeFilterBar.style.display = "flex";
  }

  function renderGraphInStage(graphPayload, windowVal, fromCache) {
    if (window.Plotly && typeof window.Plotly.purge === "function") {
      try { window.Plotly.purge(graphStage); } catch (e) {
        console.error("[Nexus-V] Failed to purge existing Plotly plot:", e);
      }
    }
    graphStage.innerHTML = "";

    var suffix = fromCache ? " • cached" : "";
    var figSpec = parseFigureSpec(graphPayload);
    if (figSpec && window.Plotly && typeof window.Plotly.newPlot === "function") {
      var plotDiv = document.createElement("div");
      plotDiv.style.width = "100%";
      plotDiv.style.minHeight = "400px";
      graphStage.appendChild(plotDiv);

      var layout = Object.assign(
        {
          paper_bgcolor: "#0b1322",
          plot_bgcolor: "#0b1322",
          font: { color: "#e6edf7" },
          autosize: true
        },
        figSpec.layout || {}
      );
      var config = Object.assign({ responsive: true, displaylogo: false }, figSpec.config || {});
      window.Plotly.newPlot(plotDiv, figSpec.data || [], layout, config).then(function (gd) {
        if (gd && typeof gd.on === "function") {
          gd.on("plotly_click", function (eventData) {
            if (eventData && Array.isArray(eventData.points) && eventData.points.length > 0) {
              applyChartPointFilter(eventData.points[0]);
            }
          });
        }
      }).catch(function (plotErr) {
        console.error("[Nexus-V] Plotly rendering error:", plotErr);
      });
      chartStatus.textContent = "Rendered (" + windowVal + ")" + suffix;
      return;
    }

    if (typeof graphPayload.html === "string" && graphPayload.html.trim().length > 0) {
      var iframe = document.createElement("iframe");
      iframe.srcdoc = graphPayload.html;
      iframe.style.width = "100%";
      iframe.style.minHeight = "420px";
      iframe.style.border = "0";
      iframe.style.borderRadius = "8px";
      graphStage.appendChild(iframe);
      chartStatus.textContent = "Rendered (" + windowVal + ")" + suffix;
      return;
    }

    var imgSrc = graphPayload.image_url || graphPayload.image;
    if (typeof imgSrc === "string" && imgSrc.trim().length > 0) {
      var img = document.createElement("img");
      img.src = imgSrc;
      img.alt = graphPayload.title || "Visualization";
      img.className = "graph-image";
      graphStage.appendChild(img);
      chartStatus.textContent = "Rendered (" + windowVal + ")" + suffix;
      return;
    }

    var pre = document.createElement("pre");
    pre.style.margin = "0";
    pre.style.color = "#e6edf7";
    pre.style.whiteSpace = "pre-wrap";
    pre.textContent = JSON.stringify(graphPayload, null, 2);
    graphStage.appendChild(pre);
    chartStatus.textContent = "Rendered (" + windowVal + ")" + suffix;
  }

  function renderCveRows(rows) {
    if (!Array.isArray(rows) || rows.length === 0) {
      cveTableBody.innerHTML =
        "<tr><td colspan=\"2\" class=\"placeholder-text\">No matching CVE records found for this view.</td></tr>";
      return;
    }
    cveTableBody.innerHTML = rows.map(function (r) {
      var cveId = escapeHtml(r.cve_id || "");
      var sev = escapeHtml(r.severity || "N/A");
      var sevClass = String(r.severity || "").toLowerCase();
      var score = (r.score !== null && r.score !== undefined) ? escapeHtml(Number(r.score).toFixed(1)) : "N/A";
      var status = escapeHtml(r.vuln_status || "N/A");
      var pub = escapeHtml(String(r.published || "").slice(0, 19).replace("T", " "));
      var desc = escapeHtml(r.description || "");
      return (
        "<tr>" +
          "<td class=\"cve-meta-cell\">" +
            "<div class=\"cve-meta-stack\">" +
              "<div class=\"cve-meta-row\">" +
                "<span class=\"cve-id-badge\">" + cveId + "</span>" +
              "</div>" +
              "<div class=\"cve-meta-row\">" +
                "<span class=\"sev-pill sev-" + escapeHtml(sevClass) + "\">" +
                  "<span>" + sev + "</span>" +
                  "<span class=\"sev-score-divider\">|</span>" +
                  "<span class=\"sev-score-val\">" + score + "</span>" +
                "</span>" +
              "</div>" +
              "<div class=\"cve-meta-row\">" +
                "<span class=\"meta-pill status-pill-badge\">" + status + "</span>" +
              "</div>" +
              "<div class=\"cve-meta-row\">" +
                "<span class=\"meta-pill date-pill\">" + pub + "</span>" +
              "</div>" +
              "<div class=\"cve-meta-row\">" +
                "<button type=\"button\" class=\"cve-detail-pill\" data-cve-id=\"" + cveId + "\">CVE Details</button>" +
              "</div>" +
            "</div>" +
          "</td>" +
          "<td class=\"desc-cell\">" + desc + "</td>" +
        "</tr>"
      );
    }).join("");
  }

  function updatePaginationControls(page, pages, total) {
    currentPage = page;
    totalPages = Math.max(1, pages || 1);
    pageInfoLabel.textContent = "Page " + currentPage + " of " + totalPages;
    cveTotalBadge.textContent = (total || 0) + " records";
    prevPageBtn.disabled = currentPage <= 1;
    nextPageBtn.disabled = currentPage >= totalPages;
  }

  async function loadGraphCves(forceRefresh) {
    var queryType = vizSelect ? vizSelect.value : "";
    var windowType = windowSelect ? windowSelect.value : "1-month";
    var pageSize = pageSizeSelect ? (parseInt(pageSizeSelect.value, 10) || 25) : 25;

    var params = new URLSearchParams({
      query_type: queryType,
      window_type: windowType,
      page: String(currentPage),
      page_size: String(pageSize)
    });
    if (chartFilter && chartFilter.severity) params.set("severity", chartFilter.severity);
    if (chartFilter && chartFilter.score_bucket) params.set("score_bucket", chartFilter.score_bucket);
    if (chartFilter && chartFilter.kev_only) params.set("kev_only", "1");

    var cacheKey = "cves:" + params.toString();
    var cachedHit = !forceRefresh && cache && cache.get(cacheKey, false) !== null;

    if (!cachedHit) {
      cveTableBody.innerHTML =
        "<tr><td colspan=\"2\" class=\"placeholder-text\">Loading matching CVE records...</td></tr>";
    }

    try {
      var fetcher = async function () {
        var headers = {};
        if (bearerToken) headers["Authorization"] = "Bearer " + bearerToken;
        var resp = await fetch(apiRecordsUrl + "?" + params.toString(), { headers: headers });
        var json = await resp.json();
        if (!resp.ok || !json.ok) {
          throw new Error(json.error || "Failed to load CVE records.");
        }
        return json;
      };

      var data = cache
        ? await cache.fetchJson(cacheKey, cache.TTL.cves, fetcher, { forceRefresh: Boolean(forceRefresh), useSession: false })
        : await fetcher();

      cveTableContext.textContent =
        "Records for " + (data.query_type || queryType) + " (" + (data.window_type || windowType) + "). Click CVE Details to inspect its overview.";
      renderCveRows(data.items || []);
      updatePaginationControls(data.page || 1, data.total_pages || 1, data.total || 0);
    } catch (err) {
      console.error("[Nexus-V] Failed to load CVE records:", err);
      cveTableBody.innerHTML =
        "<tr><td colspan=\"2\" class=\"alert alert-error\">" + escapeHtml(err.message || err) + "</td></tr>";
    }
  }

  async function loadGraph(forceRefresh) {
    var isForced = Boolean(forceRefresh);
    var queryType = vizSelect ? vizSelect.value : "";
    var windowType = windowSelect ? windowSelect.value : "1-month";
    var graphType = graphTypeSelect ? graphTypeSelect.value : "";
    var smoothRaw = smoothInput ? smoothInput.value.trim() : "";

    var cacheKey = "graph:" + [queryType, windowType, graphType || "default", smoothRaw || "default"].join("|");
    var cachedHit = !isForced && cache && cache.get(cacheKey, false) !== null;

    var selectedOption = (vizSelect && vizSelect.selectedOptions) ? vizSelect.selectedOptions[0] : null;
    var fallbackLabel = selectedOption ? selectedOption.textContent.split(" (")[0] : queryType;
    if (chartTitle) chartTitle.textContent = fallbackLabel || "Visualization";
    if (chartStatus) chartStatus.textContent = cachedHit ? "Cached" : "Loading...";
    if (loadBtn) loadBtn.disabled = true;

    currentPage = 1;
    chartFilter = null;
    updateFilterBar();
    if (isForced && cache) {
      cache.clearByPrefix("cves:");
    }

    var body = { query_type: queryType, window_type: windowType };
    if (graphType) body.graph_type = graphType;
    if (smoothRaw) {
      var parsedSmooth = parseInt(smoothRaw, 10);
      if (!Number.isNaN(parsedSmooth) && parsedSmooth > 0) {
        body.smooth = parsedSmooth;
      }
    }

    try {
      var fetcher = async function () {
        var resp = await fetch(apiGraphUrl, {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(body)
        });
        var json = await resp.json();
        if (!resp.ok || !json.ok) {
          throw new Error(json.error || "Failed to load graph.");
        }
        return json;
      };

      var data = cache
        ? await cache.fetchJson(cacheKey, cache.TTL.graph, fetcher, { forceRefresh: isForced, useSession: false })
        : await fetcher();

      var graphPayload = data.graph || {};
      if (chartTitle && graphPayload.title) {
        chartTitle.textContent = graphPayload.title;
      }
      renderGraphInStage(graphPayload, windowType, cachedHit);
      await loadGraphCves(isForced);
    } catch (err) {
      console.error("[Nexus-V] Failed to load graph:", err);
      if (chartStatus) chartStatus.textContent = "Error";
      graphStage.innerHTML = "";
      var errBox = document.createElement("div");
      errBox.className = "alert alert-error";
      errBox.textContent = String(err.message || err);
      graphStage.appendChild(errBox);
    } finally {
      if (loadBtn) loadBtn.disabled = false;
    }
  }

  if (loadBtn) {
    loadBtn.addEventListener("click", function () {
      loadGraph(true);
    });
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      if (graphTypeSelect) graphTypeSelect.value = "";
      if (smoothInput) smoothInput.value = "";
      loadGraph(true);
    });
  }
  if (pageSizeSelect) {
    pageSizeSelect.addEventListener("change", function () {
      currentPage = 1;
      loadGraphCves(false);
    });
  }
  if (prevPageBtn) {
    prevPageBtn.addEventListener("click", function () {
      if (currentPage > 1) {
        currentPage -= 1;
        loadGraphCves(false);
      }
    });
  }
  if (nextPageBtn) {
    nextPageBtn.addEventListener("click", function () {
      if (currentPage < totalPages) {
        currentPage += 1;
        loadGraphCves(false);
      }
    });
  }
  if (clearFilterBtn) {
    clearFilterBtn.addEventListener("click", function () {
      chartFilter = null;
      currentPage = 1;
      updateFilterBar();
      loadGraphCves(false);
    });
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest(".cve-detail-pill, .related-cve-btn") : null;
    if (btn && btn.dataset.cveId) {
      modal.open(btn.dataset.cveId);
    }
  });

  if (window.ResizeObserver && graphStage) {
    var stageResizeObserver = new ResizeObserver(function () {
      var plotEl = graphStage.querySelector(".js-plotly-plot");
      if (plotEl && window.Plotly && typeof window.Plotly.Plots !== "undefined") {
        window.Plotly.Plots.resize(plotEl);
      }
    });
    stageResizeObserver.observe(graphStage);
  }

  if (vizSelect && vizSelect.value) {
    loadGraph(false);
  }
})();
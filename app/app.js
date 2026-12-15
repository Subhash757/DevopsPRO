"use strict";

const DEFAULT_REPORT = {
  generated_at: null,
  pipeline_status: "PENDING",
  gate_passed: null,
  critical_vulnerabilities: 0,
  summary_note: "Default template loaded. Run python security/security-checks.py to generate live scan results.",
  stages: [
    {
      number: 1,
      name: "Checkout Source Code",
      tools: "Git / GitHub / Azure DevOps",
      status: "PENDING",
      details: "Clone repository source code"
    },
    {
      number: 2,
      name: "Code Security Testing",
      tools: "unittest + Bandit + Gitleaks",
      status: "PENDING",
      details: "Run Python tests, SAST, and secret detection"
    },
    {
      number: 3,
      name: "Dependency & Image Scanning",
      tools: "pip check + Docker + Trivy",
      status: "PENDING",
      details: "Verify packages and scan container image"
    },
    {
      number: 4,
      name: "Deployment",
      tools: "Docker + Nginx",
      status: "PENDING",
      details: "Start local container on localhost:8080"
    },
    {
      number: 5,
      name: "Dynamic Security Testing",
      tools: "OWASP ZAP + PowerShell",
      status: "PENDING",
      details: "Baseline scan and deployment health check"
    }
  ],
  scanners: [
    {
      check_type: "Python source scan",
      tool: "Bandit",
      status: "PENDING",
      severities: { critical: 0, high: 0, medium: 0, low: 0 },
      details: "Awaiting Bandit SAST run"
    },
    {
      check_type: "Secret detection",
      tool: "Gitleaks",
      status: "PENDING",
      severities: { critical: 0, high: 0, medium: 0, low: 0 },
      details: "Awaiting Gitleaks secret scan"
    },
    {
      check_type: "Docker image scan",
      tool: "Trivy",
      status: "PENDING",
      severities: { critical: 0, high: 0, medium: 0, low: 0 },
      details: "Awaiting Trivy image scan"
    },
    {
      check_type: "Web application scan",
      tool: "OWASP ZAP",
      status: "PENDING",
      severities: { critical: 0, high: 0, medium: 0, low: 0 },
      details: "Awaiting OWASP ZAP dynamic scan"
    }
  ],
  findings: [],
  local_endpoints: [
    { path: "/health", purpose: "Container and service liveness endpoint", status: "NOT CHECKED" },
    { path: "/users/settings/v1", purpose: "Optional local API test route (user settings)", status: "NOT CHECKED" },
    { path: "/geofence/users/v1", purpose: "Optional local API test route (geofence users)", status: "NOT CHECKED" }
  ]
};

const REQUIRED_HEADERS = [
  "x-content-type-options",
  "x-frame-options",
  "content-security-policy",
  "referrer-policy"
];

function statusClass(status) {
  const normalized = String(status || "PENDING").toUpperCase();
  if (normalized === "PASS" || normalized === "OK" || normalized === "200") {
    return "badge-pass";
  }
  if (normalized === "FAIL" || normalized === "ERROR" || normalized === "CRITICAL") {
    return "badge-fail";
  }
  if (normalized === "INFO" || normalized === "READY") {
    return "badge-info";
  }
  return "badge-pending";
}

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) {
    el.className = className;
  }
  if (text !== undefined && text !== null) {
    el.textContent = String(text);
  }
  return el;
}

function renderStages(stages) {
  const container = document.getElementById("pipelineStages");
  container.replaceChildren();

  stages.forEach((stage) => {
    const card = createEl("article", "stage-card");

    const top = createEl("div", "stage-top");
    top.appendChild(createEl("span", "stage-num", `Stage ${stage.number}`));
    top.appendChild(createEl("span", `badge ${statusClass(stage.status)}`, stage.status));

    card.appendChild(top);
    card.appendChild(createEl("h3", "stage-title", stage.name));
    card.appendChild(createEl("p", "stage-tools", stage.tools));
    if (stage.details) {
      card.appendChild(createEl("p", "stage-tools", stage.details));
    }

    container.appendChild(card);
  });
}

function formatSeveritySummary(sev) {
  if (!sev) {
    return "C:0 / H:0 / M:0 / L:0";
  }
  const c = sev.critical ?? 0;
  const h = sev.high ?? 0;
  const m = sev.medium ?? 0;
  const l = sev.low ?? 0;
  return `C:${c} / H:${h} / M:${m} / L:${l}`;
}

function renderScanners(scanners) {
  const tbody = document.getElementById("scanResultsBody");
  tbody.replaceChildren();

  scanners.forEach((scan) => {
    const row = document.createElement("tr");

    row.appendChild(createEl("td", null, scan.check_type));
    row.appendChild(createEl("td", null, scan.tool));

    const statusCell = document.createElement("td");
    statusCell.appendChild(createEl("span", `badge ${statusClass(scan.status)}`, scan.status));
    row.appendChild(statusCell);

    row.appendChild(createEl("td", null, formatSeveritySummary(scan.severities)));
    row.appendChild(createEl("td", null, scan.details || "-"));

    tbody.appendChild(row);
  });
}

function renderFindings(findings) {
  const list = document.getElementById("findingsList");
  list.replaceChildren();

  if (!Array.isArray(findings) || findings.length === 0) {
    list.appendChild(
      createEl(
        "p",
        "empty-state",
        "No security findings recorded in the active report."
      )
    );
    return;
  }

  findings.forEach((item) => {
    const card = createEl("article", "finding-item");
    const head = createEl("div", "finding-head");
    head.appendChild(createEl("span", "finding-title", `${item.tool || "Scanner"}: ${item.title || item.id || "Finding"}`));
    head.appendChild(createEl("span", `badge ${statusClass(item.severity === "CRITICAL" || item.severity === "HIGH" ? "FAIL" : "PENDING")}`, item.severity || "INFO"));

    const metaParts = [];
    if (item.location) metaParts.push(`Location: ${item.location}`);
    if (item.description) metaParts.push(item.description);

    card.appendChild(head);
    card.appendChild(createEl("div", "finding-meta", metaParts.join(" — ") || "See raw JSON report for full details."));
    list.appendChild(card);
  });
}

function renderEndpoints(endpoints) {
  const list = document.getElementById("endpointResults");
  list.replaceChildren();

  endpoints.forEach((ep) => {
    const card = createEl("article", "endpoint-item");
    const head = createEl("div", "endpoint-head");
    head.appendChild(createEl("code", "endpoint-path", ep.path));
    head.appendChild(createEl("span", `badge ${statusClass(ep.status)}`, ep.status || "NOT CHECKED"));

    card.appendChild(head);
    card.appendChild(createEl("div", "endpoint-meta", ep.purpose || ""));
    if (ep.headersNote) {
      card.appendChild(createEl("div", "endpoint-meta", ep.headersNote));
    }
    list.appendChild(card);
  });
}

function applyReport(report, sourceLabel) {
  const data = { ...DEFAULT_REPORT, ...report };

  document.getElementById("kpiStages").textContent = String((data.stages || []).length || 5);
  document.getElementById("kpiScanners").textContent = String(
    Math.min(4, (data.scanners || []).length || 4)
  );
  document.getElementById("kpiCritical").textContent = String(data.critical_vulnerabilities ?? 0);

  const statusBadge = document.getElementById("kpiStatusBadge");
  const statusText = String(data.pipeline_status || "PENDING").toUpperCase();
  statusBadge.className = `badge ${statusClass(statusText)}`;
  statusBadge.textContent = statusText;

  const gateBadge = document.getElementById("gateSummaryBadge");
  if (data.gate_passed === true) {
    gateBadge.className = "badge badge-pass";
    gateBadge.textContent = "Gate: PASS";
  } else if (data.gate_passed === false) {
    gateBadge.className = "badge badge-fail";
    gateBadge.textContent = "Gate: BLOCKED";
  } else {
    gateBadge.className = "badge badge-pending";
    gateBadge.textContent = "Gate: Pending";
  }

  const banner = document.getElementById("statusBanner");
  const bannerText = document.getElementById("bannerText");
  if (statusText === "PASS") {
    banner.className = "banner banner-pass";
    bannerText.textContent = data.summary_note || "All executed security gates passed with 0 critical vulnerabilities.";
  } else if (statusText === "FAIL") {
    banner.className = "banner banner-fail";
    bannerText.textContent = data.summary_note || "Security gate failed. Review findings before deploying.";
  } else {
    banner.className = "banner banner-info";
    bannerText.textContent = data.summary_note || DEFAULT_REPORT.summary_note;
  }

  document.getElementById("pipelineTimestamp").textContent = data.generated_at
    ? `Last run: ${data.generated_at}`
    : "Last run: Not run yet";
  document.getElementById("reportSourceText").textContent = `Report source: ${sourceLabel}`;

  renderStages(data.stages || DEFAULT_REPORT.stages);
  renderScanners(data.scanners || DEFAULT_REPORT.scanners);
  renderFindings(data.findings || []);
  renderEndpoints(data.local_endpoints || DEFAULT_REPORT.local_endpoints);
}

async function fetchSummaryReport() {
  const candidates = ["./reports/security-summary.json", "../reports/security-summary.json"];

  for (const url of candidates) {
    try {
      const response = await fetch(`${url}?t=${Date.now()}`, { cache: "no-store" });
      if (response.ok) {
        const json = await response.json();
        applyReport(json, url);
        return;
      }
    } catch (_err) {
      // Fall back to next candidate or default template when opened over file://
    }
  }

  applyReport(DEFAULT_REPORT, "Default template (no live report fetched)");
}

async function probeLocalEndpoints() {
  if (window.location.protocol === "file:") {
    renderEndpoints(
      DEFAULT_REPORT.local_endpoints.map((ep) => ({
        ...ep,
        status: "INFO",
        headersNote: "Serve via Docker/Nginx or python app/demo_api.py on http://localhost:8080 to probe live headers."
      }))
    );
    return;
  }

  const checked = [];
  for (const ep of DEFAULT_REPORT.local_endpoints) {
    try {
      const resp = await fetch(ep.path, { cache: "no-store" });
      const missingHeaders = REQUIRED_HEADERS.filter((h) => !resp.headers.get(h));
      const ok = resp.ok && missingHeaders.length === 0;
      checked.push({
        ...ep,
        status: ok ? "PASS" : resp.ok ? "PENDING" : "FAIL",
        headersNote: resp.ok
          ? missingHeaders.length === 0
            ? `HTTP ${resp.status} — All ${REQUIRED_HEADERS.length} core security headers present`
            : `HTTP ${resp.status} — Missing headers: ${missingHeaders.join(", ")}`
          : `HTTP ${resp.status} returned`
      });
    } catch (err) {
      checked.push({
        ...ep,
        status: "FAIL",
        headersNote: `Request failed (${err.message}). Start python app/demo_api.py or Nginx container.`
      });
    }
  }

  renderEndpoints(checked);
}

function initEventHandlers() {
  document.getElementById("refreshBtn").addEventListener("click", fetchSummaryReport);
  document.getElementById("probeApiBtn").addEventListener("click", probeLocalEndpoints);

  document.getElementById("reportFileInput").addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || "{}"));
        applyReport(parsed, `Local file (${file.name})`);
      } catch (_err) {
        applyReport(
          {
            ...DEFAULT_REPORT,
            pipeline_status: "FAIL",
            summary_note: `Could not parse ${file.name} as valid JSON.`
          },
          `Invalid file (${file.name})`
        );
      }
    };
    reader.readAsText(file);
  });

  const themeBtn = document.getElementById("themeToggleBtn");
  themeBtn.addEventListener("click", () => {
    const current = document.body.getAttribute("data-theme") || "dark";
    const next = current === "dark" ? "light" : "dark";
    document.body.setAttribute("data-theme", next);
    themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initEventHandlers();
  fetchSummaryReport();
});

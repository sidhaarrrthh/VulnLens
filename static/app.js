
"use strict";

/* VulnLens frontend */

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

let appState = {};
let allFindings = [];
let allSources = [];
let selectedFiles = [];
let aiResults = {};
let patternData = [];
let rescanData = null;

const esc = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (char) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;",
        '"': "&quot;", "'": "&#39;"
    })[char]);

const pretty = (value) => {
    if (value === null || value === undefined || value === "") return "—";
    return typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
};

/* Notifications */

function notify(message, type = "info", scope = "global") {
    const box = $("#notice");

    if (!box) {
        alert(message);
        return;
    }

    // Only show AI notifications while the AI Analysis page is active.
    if (
        scope === "ai" &&
        !$("#view-ai")?.classList.contains("active")
    ) {
        return;
    }

    box.textContent = message;
    box.className = `notice ${type}`;
    box.dataset.scope = scope;
    box.classList.remove("hidden");

    clearTimeout(notify.timer);

    notify.timer = setTimeout(() => {
        box.classList.add("hidden");
        box.dataset.scope = "";
    }, 5000);
}

async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };

    if (!["GET", "HEAD"].includes(method)) {
        headers["X-VulnLens"] = "1";
    }

    const response = await fetch(path, { ...options, headers });
    const contentType = response.headers.get("content-type") || "";
    const data = contentType.includes("application/json")
        ? await response.json()
        : await response.text();

    if (!response.ok) {
        throw new Error(
            typeof data === "object"
                ? data.detail || data.message || JSON.stringify(data)
                : data || `Request failed (${response.status})`
        );
    }

    return data;
}

async function sendJSON(path, method, body) {
    return api(path, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
    });
}

/* Navigation */

function showView(name) {
    // Hide AI notification whenever the user leaves AI Analysis.
    if (name !== "ai") {
        const aiNotice = $("#ai-notice");

        if (aiNotice) {
            aiNotice.classList.add("hidden");
            clearTimeout(notify.aiTimer);
        }
    }

    $$(".view").forEach((view) => {
        view.classList.toggle("active", view.id === `view-${name}`);
    });

    $$(".nav-item[data-view]").forEach((item) => {
        item.classList.toggle("active", item.dataset.view === name);
    });

    const active = $(`.nav-item[data-view="${name}"]`);

    if ($("#page-title") && active) {
        $("#page-title").textContent = active.textContent.trim();
    }
}

function setupNavigation() {
    $$(".nav-item[data-view]").forEach((item) => {
        item.addEventListener("click", () => showView(item.dataset.view));
    });

    $$("[data-go]").forEach((item) => {
        item.addEventListener("click", () => showView(item.dataset.go));
    });

    $("#quick-upload")?.addEventListener("click", () => {
        showView("uploads");
        $("#file-input")?.click();
    });
}

/* Findings and overview */

function severityClass(value) {
    const severity = String(value || "unknown").toLowerCase();
    return ["critical", "high", "medium", "low", "info"].includes(severity)
        ? severity : "unknown";
}

function severityBadge(value) {
    return `<span class="severity ${severityClass(value)}">${esc(value || "Unknown")}</span>`;
}

/* Format scores without converting missing values to zero */

function scoreLabel(value) {
    if (value === null || value === undefined || value === "") {
        return "—";
    }

    const number = Number(value);
    return Number.isFinite(number) ? number.toFixed(1) : "—";
}

/* CVSS is a technical score out of 10 */

function cvssLabel(value) {
    const score = scoreLabel(value);
    return score === "—" ? "—" : `${score}/10`;
}

/* VulnLens risk score is a contextual score out of 100 */

function riskLabel(value) {
    const score = scoreLabel(value);
    return score === "—" ? "—" : `${score}/100`;
}

/* Severity distribution */

function renderSeverityDistribution(findings) {
    const levels = ["critical", "high", "medium", "low", "info"];
    const counts = Object.fromEntries(levels.map((level) => [level, 0]));

    findings.forEach((finding) => {
        const severity = severityClass(finding.severity);

        if (Object.prototype.hasOwnProperty.call(counts, severity)) {
            counts[severity]++;
        }
    });

    const total = findings.length;

    if ($("#severity-total")) {
        $("#severity-total").textContent =
            `${total} ${total === 1 ? "Finding" : "Findings"}`;
    }

    levels.forEach((level) => {
        const count = counts[level];
        const percentage = total ? (count / total) * 100 : 0;

        const countElement = $(`#severity-${level}`);
        const percentageElement = $(`#severity-${level}-pct`);
        const segment = $(`#severity-bar .severity-segment.${level}`);

        if (countElement) countElement.textContent = count;
        if (percentageElement) percentageElement.textContent = `${percentage.toFixed(0)}%`;

        if (segment) {
            segment.style.width = `${percentage}%`;
            segment.style.display = percentage > 0 ? "block" : "none";
        }
    });
}

function renderOverview() {
    const counts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0
    };

    allFindings.forEach((finding) => {
        const severity = severityClass(finding.severity);
        if (counts[severity] !== undefined) counts[severity]++;
    });

    const setText = (id, value) => {
        if ($(id)) $(id).textContent = value;
    };

    setText("#m-total", allFindings.length);
    setText("#m-critical", counts.critical);
    setText("#m-high", counts.high);
    setText("#m-assets", new Set(
        allFindings.map((f) => f.asset).filter(Boolean)
    ).size);

    renderSeverityDistribution(allFindings);

    const priority = [...allFindings]
        .sort((a, b) => Number(b.score || 0) - Number(a.score || 0))
        .slice(0, 5);

    if ($("#priority-list")) {
        $("#priority-list").innerHTML = priority.map((f) => `
            <div class="priority-item">
                <div>
                    <strong>${esc(f.title || f.cve || "Untitled finding")}</strong>
                    <small>${esc(f.asset || "Unknown asset")} · ${esc(f.tool || "Unknown tool")}</small>
                </div>
                <span>${riskLabel(f.score)}</span>
            </div>
        `).join("") || "<p>No findings available.</p>";
    }

    if ($("#recent-body")) {
        $("#recent-body").innerHTML = allFindings.slice(0, 5).map((f) => `
            <tr>
                <td>${esc(f.title || f.cve || "Untitled")}</td>
                <td>${esc(f.asset || "—")}</td>
                <td>${severityBadge(f.severity)}</td>
                <td>${cvssLabel(f.cvss)}</td>
                <td>${riskLabel(f.score)}</td>
                <td>${esc(f.tool || "—")}</td>
            </tr>
        `).join("") || `<tr><td colspan="6">No findings available.</td></tr>`;
    }

    if ($("#intel-status")) {
        $("#intel-status").textContent =
            appState.intel_status || "Threat intelligence status unavailable";
    }
}

function renderFindings() {
    const search = ($("#finding-search")?.value || "").toLowerCase();
    const severity = ($("#severity-filter")?.value || "").toLowerCase();
    const tool = ($("#tool-filter")?.value || "").toLowerCase();

    const filtered = allFindings.filter((f) => {
        const text = [
            f.title, f.cve, f.asset, f.tool, f.description, f.cwe
        ].join(" ").toLowerCase();

        return (!search || text.includes(search))
            && (!severity || String(f.severity).toLowerCase() === severity)
            && (!tool || String(f.tool).toLowerCase() === tool);
    });

    if (!$("#findings-body")) return;

    $("#findings-body").innerHTML = filtered.map((f) => {
        let intelligence = "—";

        if (f.kev) {
            intelligence = "CISA KEV";
        } else if (f.epss !== null && f.epss !== undefined) {
            const epssValue = Number(f.epss);
            intelligence = Number.isFinite(epssValue)
                ? `EPSS: ${epssValue.toFixed(4)}`
                : "—";
        }

        return `
            <tr class="finding-row" data-index="${allFindings.indexOf(f)}">
                <td>${riskLabel(f.score)}</td>
                <td>${esc(f.title || f.cve || "Untitled finding")}</td>
                <td>${esc(f.asset || "—")}</td>
                <td>${severityBadge(f.severity)}</td>
                <td>${cvssLabel(f.cvss)}</td>
                <td>${esc(f.cve || "—")}</td>
                <td>${esc(f.tool || "—")}</td>
                <td>${esc(intelligence)}</td>
            </tr>
        `;
    }).join("") || `<tr><td colspan="8">No matching findings.</td></tr>`;

    if ($("#finding-count")) {
        $("#finding-count").textContent = `${filtered.length} findings`;
    }

    $$(".finding-row").forEach((row) => {
        row.addEventListener("click", () => {
            const finding = allFindings[Number(row.dataset.index)];
            if (finding) showFinding(finding);
        });
    });
}

function showFinding(finding) {
    const dialog = $("#finding-dialog");
    const detail = $("#finding-detail");
    if (!dialog || !detail) return;

    const fields = [
        ["Title", finding.title],
        ["CVE", finding.cve],
        ["CWE", finding.cwe],
        ["Severity", finding.severity],
        ["Risk score", riskLabel(finding.score)],
        ["CVSS", cvssLabel(finding.cvss)],
        ["EPSS", finding.epss],
        ["CISA KEV", finding.kev],
        ["Asset", finding.asset],
        ["Location", finding.location],
        ["Scanner", finding.tool],
        ["Description", finding.description],
        ["Remediation", finding.fix],
        ["References", finding.refs]
    ];

    const ai = aiResults[finding.key];

    detail.innerHTML = `
        <h2>${esc(finding.title || finding.cve || "Finding details")}</h2>
        ${fields.map(([label, value]) => `
            <section class="detail-field">
                <strong>${esc(label)}</strong>
                <pre>${esc(pretty(value))}</pre>
            </section>
        `).join("")}
        ${ai ? `<h3>AI analysis</h3><pre>${esc(pretty(ai))}</pre>` : ""}
        <button type="button" id="close-finding">Close</button>`;

    $("#close-finding")?.addEventListener("click", () => dialog.close());
    if (!dialog.open) dialog.showModal();
}

/* Scanner sources */

function renderSources() {
    if (!$("#sources-body")) return;

    $("#sources-body").innerHTML = allSources.map((source) => {
        const name = typeof source === "string" ? source : source.name;
        const details = typeof source === "string" ? {} : source;

        return `
            <tr>
                <td>${esc(name)}</td>
                <td>${esc(details.tool || details.type || "—")}</td>
                <td>${esc(details.count ?? details.findings ?? "—")}</td>
                <td>${esc(details.status || details.error || "Loaded")}</td>
                <td><button class="remove-source" data-name="${esc(name)}">Remove</button></td>
            </tr>`;
    }).join("") || `<tr><td colspan="5">No scanner files uploaded.</td></tr>`;

    $$(".remove-source").forEach((button) => {
        button.addEventListener("click", async () => {
            try {
                await api(`/api/sources/${encodeURIComponent(button.dataset.name)}`, {
                    method: "DELETE"
                });
                notify("Source removed.", "success");
                await loadData();
            } catch (error) {
                notify(error.message, "error");
            }
        });
    });
}

/* Scanner upload */

function setupUploads() {
    const input = $("#file-input");
    const zone = $("#drop-zone");
    const uploadButton = $("#upload-btn");

    function selectFiles(files) {
        selectedFiles = [...files];

        if ($("#selected-files")) {
            $("#selected-files").innerHTML = selectedFiles.map((file) => `
                <div>${esc(file.name)}
                <small>(${(file.size / 1024).toFixed(1)} KB)</small></div>
            `).join("") || "No files selected.";
        }

        if (uploadButton) {
            uploadButton.disabled = selectedFiles.length === 0;
            uploadButton.removeAttribute("aria-disabled");
        }
    }

    input?.addEventListener("change", () => selectFiles(input.files));

    zone?.addEventListener("dragover", (event) => {
        event.preventDefault();
        zone.classList.add("drag-over");
    });

    zone?.addEventListener("dragleave", () => {
        zone.classList.remove("drag-over");
    });

    zone?.addEventListener("drop", (event) => {
        event.preventDefault();
        zone.classList.remove("drag-over");
        selectFiles(event.dataTransfer.files);
    });

    uploadButton?.addEventListener("click", async () => {
        if (!selectedFiles.length) {
            notify("Select at least one scanner report first.", "error");
            return;
        }

        const form = new FormData();
        selectedFiles.forEach((file) => form.append("files", file));

        uploadButton.disabled = true;
        uploadButton.textContent = "Uploading...";

        try {
            await api("/api/upload", {
                method: "POST",
                body: form
            });

            selectedFiles = [];
            if (input) input.value = "";
            if ($("#selected-files")) {
                $("#selected-files").textContent = "No files selected.";
            }

            notify("Scanner reports uploaded successfully.", "success");
            await loadData();

        } catch (error) {
            notify(`Upload failed: ${error.message}`, "error");

        } finally {
            uploadButton.textContent = "Upload Files";
            uploadButton.disabled = selectedFiles.length === 0;
        }
    });

    $("#clear-btn")?.addEventListener("click", async () => {
        if (!confirm("Remove all uploaded scanner data?")) return;

        try {
            await api("/api/clear", { method: "POST" });
            notify("Scanner data cleared.", "success");
            await loadData();
        } catch (error) {
            notify(error.message, "error");
        }
    });

    if (uploadButton) {
        uploadButton.disabled = selectedFiles.length === 0;
    }
}

/* Asset management */

function renderAssets() {
    if (!$("#assets-body")) return;

    const assets = appState.assets || {};
    const entries = Array.isArray(assets)
        ? assets
        : Object.entries(assets).map(([asset, details]) => ({
            asset, ...(details || {})
        }));

    const exposures = appState.exposures || ["internal", "internet-facing"];
    const criticalities = appState.criticalities || ["low", "medium", "high", "critical"];

    $("#assets-body").innerHTML = entries.map((item) => `
        <tr>
            <td><strong>${esc(item.asset || item.name || "")}</strong></td>
            <td><select class="asset-exposure">
                ${exposures.map((v) => `<option ${v === item.exposure ? "selected" : ""}>${esc(v)}</option>`).join("")}
            </select></td>
            <td><select class="asset-criticality">
                ${criticalities.map((v) => `<option ${v === item.business_criticality ? "selected" : ""}>${esc(v)}</option>`).join("")}
            </select></td>
            <td><input class="asset-classification" value="${esc(item.data_classification || "")}"></td>
            <td><input class="asset-owner" value="${esc(item.owner || "")}"></td>
        </tr>
    `).join("") || `<tr><td colspan="5">No assets identified yet.</td></tr>`;
}

async function saveAssets() {
    const assets = $$("#assets-body tr").map((row) => {
        const name = row.querySelector("td strong")?.textContent.trim();
        if (!name) return null;

        return {
            asset: name,
            exposure: row.querySelector(".asset-exposure")?.value || "internal",
            business_criticality: row.querySelector(".asset-criticality")?.value || "medium",
            data_classification: row.querySelector(".asset-classification")?.value || "",
            owner: row.querySelector(".asset-owner")?.value || ""
        };
    }).filter(Boolean);

    await sendJSON("/api/assets", "PUT", { assets });
    notify("Asset information saved.", "success");
    await loadData();
}

/* AI job status */

function updateAIJob(job) {
    if (!job) return;

    const title = $("#ai-job-title");
    const status = $("#ai-job-status");
    const progress = $("#ai-progress");

    if (!title || !status || !progress) return;

    const running = Boolean(job.running);
    const completed = Number(job.completed || 0);
    const total = Number(job.total || 0);

    title.textContent = running
        ? "AI Analysis Running"
        : "AI Analysis Status";

    if (running) {
        status.textContent =
            `Analyzing findings: ${completed} / ${total} completed`;
    } else if (total > 0) {
        status.textContent =
            `Analysis completed: ${completed} / ${total} findings`;
    } else {
        status.textContent = "No analysis job running.";
    }

    const percentage = total > 0
        ? Math.min(100, (completed / total) * 100)
        : 0;

    progress.style.width = `${percentage}%`;
}

/* AI analysis */

function renderAI() {
    const container = $("#ai-results");
    if (!container) return;

    const entries = Object.entries(aiResults || {});

    if (!entries.length) {
        container.innerHTML = `<p>No analysis results yet.</p>`;
        return;
    }

    container.innerHTML = entries.map(([key, result]) => {
        let data = result;

        if (typeof data === "string") {
            try {
                data = JSON.parse(data);
            } catch {
                return `
                    <article class="analysis-card">
                        <h3>${esc(key)}</h3>
                        <p>${esc(data)}</p>
                    </article>
                `;
            }
        }

        if (data && typeof data === "object") {
            data = data.result || data.analysis || data;
        }

        if (!data || typeof data !== "object") return "";

        const steps = Array.isArray(data.remediation_steps)
            ? data.remediation_steps
            : [];

        return `
            <article class="analysis-card">

                <div class="analysis-card-header">
                    <h3>Finding: ${esc(key)}</h3>
                    <span class="analysis-priority">
                        ${esc(data.contextual_priority || "Unclassified")}
                    </span>
                </div>

                <div class="analysis-meta">
                    AI Status: ${esc(data._ai_status || "Unknown")}
                </div>

                <section class="analysis-section">
                    <h4>Priority Rationale</h4>
                    <p>${esc(data.priority_rationale || "Not available.")}</p>
                </section>

                <section class="analysis-section">
                    <h4>Plain-language Explanation</h4>
                    <p>${esc(data.plain_language_explanation || "Not available.")}</p>
                </section>

                <section class="analysis-section">
                    <h4>Recommended Remediation</h4>
                    ${
                        steps.length
                            ? `<ol>${steps.map(step => `<li>${esc(step)}</li>`).join("")}</ol>`
                            : "<p>No remediation steps available.</p>"
                    }
                </section>

            </article>
        `;
    }).join("");
}

/* Recurring patterns */

function renderPatterns() {
    if ($("#patterns-body")) {
        $("#patterns-body").innerHTML = patternData.map((row) => {
            const values = row && typeof row === "object"
                ? Object.values(row) : [row];

            return `<tr>${values.map((v) => `<td>${esc(pretty(v))}</td>`).join("")}</tr>`;
        }).join("") || `<tr><td colspan="3">No recurring patterns identified.</td></tr>`;
    }

    if ($("#pattern-summary")) {
        const summary = String(appState.pattern_summary || "").trim();

        $("#pattern-summary").textContent =
            summary.replace(/^[-–—]\s*/, "") || "No summary available.";
    }
}


/* Baseline and rescan */

function renderRescan() {
    const data = rescanData || {};
    const baseline = data.baseline;

    if ($("#baseline-info")) {
        $("#baseline-info").textContent = baseline
            ? `${baseline.label || "Baseline"} · ${baseline.count ?? "?"} findings · ${baseline.saved_at || ""}`
            : "No baseline saved.";
    }

    if ($("#r-fixed")) $("#r-fixed").textContent = data.fixed?.length ?? 0;
    if ($("#r-new")) $("#r-new").textContent = data.new?.length ?? 0;
    if ($("#r-persisting")) $("#r-persisting").textContent = data.persisting?.length ?? 0;

    if ($("#rescan-details")) {
        const groups = [
            ["Fixed", data.fixed || []],
            ["New", data.new || []],
            ["Persisting", data.persisting || []]
        ];

        $("#rescan-details").innerHTML = groups.map(([title, items]) => `
            <section>
                <h3>${esc(title)}</h3>
                ${items.length
                    ? `<ul>${items.map((item) => `<li>${esc(pretty(item.title || item.cve || item.id || item))}</li>`).join("")}</ul>`
                    : "<p>None</p>"}
            </section>
        `).join("");
    }
}

/* Settings */

function fillSettings() {
    const settings = appState.settings || {};
    const weights = appState.weights || {};

    if ($("#ollama-url")) {
        $("#ollama-url").value = settings.ollama_url || "http://127.0.0.1:11434";
    }

    if ($("#model-name")) $("#model-name").value = settings.model || "";
    if ($("#top-n")) $("#top-n").value = settings.top_n ?? 20;
    if ($("#timeout")) $("#timeout").value = settings.timeout ?? 60;
    if ($("#use-intel")) $("#use-intel").checked = settings.use_intel !== false;

    $$("#weights-form input[name]").forEach((input) => {
        if (weights[input.name] !== undefined) {
            input.value = weights[input.name];
        }
    });
}

/* Load backend data */

async function loadData() {
    const [state, findingData, aiData, patterns, rescan] = await Promise.all([
        api("/api/state"),
        api("/api/findings"),
        api("/api/ai"),
        api("/api/patterns"),
        api("/api/rescan")
    ]);

    appState = { ...state, ...findingData };
    allFindings = findingData.findings || [];
    allSources = state.sources || [];
    aiResults = aiData.results || {};
    patternData = patterns.rows || [];
    rescanData = rescan;

    if (patterns.summary) {
        appState.pattern_summary = patterns.summary;
    }

    const toolFilter = $("#tool-filter");

    if (toolFilter) {
        const currentTool = toolFilter.value;
        const tools = [...new Set(
            allFindings.map((f) => f.tool).filter(Boolean)
        )].sort();

        toolFilter.innerHTML = `
            <option value="">All Scanners</option>
            ${tools.map((tool) => `
                <option value="${esc(tool)}">${esc(tool)}</option>
            `).join("")}
        `;

        if (tools.includes(currentTool)) {
            toolFilter.value = currentTool;
        }
    }

    renderOverview();
    renderFindings();
    renderSources();
    renderAssets();
    renderAI();
    renderPatterns();
    renderRescan();
    fillSettings();
    updateAIJob(aiData.job || state.job);
}

/* Event handlers */

function setupActions() {
    $("#refresh-btn")?.addEventListener("click", async () => {
        try {
            await loadData();
            notify("Dashboard refreshed.", "success");
        } catch (error) {
            notify(error.message, "error");
        }
    });

    $("#save-assets")?.addEventListener("click", async () => {
        try {
            await saveAssets();
        } catch (error) {
            notify(error.message, "error");
        }
    });

    $("#finding-search")?.addEventListener("input", renderFindings);
    $("#severity-filter")?.addEventListener("change", renderFindings);
    $("#tool-filter")?.addEventListener("change", renderFindings);

    /* AI analysis notification is restricted to the AI Analysis page. */

    $
    $("#run-ai")?.addEventListener("click", async () => {
        try {
            await sendJSON("/api/ai/run", "POST", {});

        // Display only if the user is still on AI Analysis.
            if ($("#view-ai")?.classList.contains("active")) {
                notify("AI analysis started.", "success", "ai");
        }

        await loadData();

    } catch (error) {
        notify(error.message, "error");
    }
});


    $("#summarize-patterns")?.addEventListener("click", async () => {
        try {
            await sendJSON("/api/patterns/summarize", "POST", {});
            await loadData();
            notify("Pattern analysis completed.", "success");
        } catch (error) {
            notify(error.message, "error");
        }
    });

    $("#save-settings")?.addEventListener("click", async () => {
        try {
            await sendJSON("/api/settings", "PUT", {
                ollama_url: $("#ollama-url")?.value.trim(),
                model: $("#model-name")?.value.trim(),
                top_n: Number($("#top-n")?.value || 20),
                timeout: Number($("#timeout")?.value || 60),
                use_intel: $("#use-intel")?.checked ?? true
            });

            const weights = {};

            $$("#weights-form input[name]").forEach((input) => {
                weights[input.name] = Number(input.value);
            });

            if (Object.keys(weights).length) {
                await sendJSON("/api/weights", "PUT", { weights });
            }

            notify("Settings saved.", "success");
            await loadData();

        } catch (error) {
            notify(error.message, "error");
        }
    });

    $("#reset-weights")?.addEventListener("click", () => {
        const defaults = appState.default_weights || {};

        $$("#weights-form input[name]").forEach((input) => {
            if (defaults[input.name] !== undefined) {
                input.value = defaults[input.name];
            }
        });
    });

    $("#check-models")?.addEventListener("click", async () => {
        try {
            const result = await api("/api/models");
            const models = result.models || result;

            $("#models-list").textContent = Array.isArray(models)
                ? models.map((m) => typeof m === "string" ? m : m.name || JSON.stringify(m)).join("\n")
                : pretty(models);

        } catch (error) {
            notify(error.message, "error");
        }
    });

    $("#load-baseline")?.addEventListener("click", () => {
        $("#baseline-file")?.click();
    });

    $("#baseline-file")?.addEventListener("change", async (event) => {
        const file = event.target.files?.[0];
        if (!file) return;

        try {
            const baseline = JSON.parse(await file.text());
            await sendJSON("/api/baseline", "PUT", baseline);
            notify("Baseline imported.", "success");
            await loadData();

        } catch (error) {
            notify(`Could not import baseline: ${error.message}`, "error");
        }

        event.target.value = "";
    });

    $("#save-baseline")?.addEventListener("click", async () => {
        const label = prompt("Enter a name for this baseline:", "Current scan");
        if (label === null) return;

        try {
            await sendJSON("/api/baseline", "POST", { label });
            notify("Baseline saved.", "success");
            await loadData();

        } catch (error) {
            notify(error.message, "error");
        }
    });
}

/* Start application */

async function initialize() {
    setupNavigation();
    setupUploads();
    setupActions();

    try {
        await loadData();
    } catch (error) {
        notify(`Could not load dashboard: ${error.message}`, "error");
        console.error(error);
    }

    setInterval(async () => {
        try {
            const [aiData, rescan] = await Promise.all([
                api("/api/ai"),
                api("/api/rescan")
            ]);

            aiResults = aiData.results || aiResults;
            rescanData = rescan;

            updateAIJob(aiData.job);
            renderAI();
            renderRescan();

        } catch (error) {
            console.warn("Background refresh failed:", error);
        }
    }, 5000);
}

document.addEventListener("DOMContentLoaded", initialize);
// frontend/js/app.js

document.addEventListener("DOMContentLoaded", () => {
    // Globals
    let riskChartInstance = null;
    const API_BASE = ""; 

    // DOM Elements - Navigation
    const navButtons = document.querySelectorAll(".nav-btn");
    const tabPanes = document.querySelectorAll(".tab-pane");

    // DOM Elements - Toast
    const toast = document.getElementById("toast");
    const toastMessage = document.getElementById("toast-message");
    const toastIcon = document.getElementById("toast-icon");

    // DOM Elements - Banners & Engine
    const engineBanner = document.getElementById("engine-banner");
    const engineStatusText = document.getElementById("engine-status-text");
    const enginePulse = document.getElementById("engine-pulse");
    const diagModelStatus = document.getElementById("diag-model-status");
    const diagBlacklistCount = document.getElementById("diag-blacklist-count");

    // DOM Elements - Analyzer
    const analyzerForm = document.getElementById("analyzer-form");
    const urlInput = document.getElementById("url-input");
    const scanBtnText = document.getElementById("scan-btn-text");
    const scanLoader = document.getElementById("scan-loader");
    const scanBtn = document.getElementById("scan-btn");
    
    // Checklist panel
    const scanTerminal = document.getElementById("scan-terminal");

    // Result Elements
    const analysisResult = document.getElementById("analysis-result");
    const analysisMethodBadge = document.getElementById("analysis-method-badge");
    const gaugeFill = document.getElementById("gauge-fill");
    const riskScoreValue = document.getElementById("risk-score-value");
    const riskLevelBadge = document.getElementById("risk-level-badge");
    const riskDescription = document.getElementById("risk-description");
    const scannedUrlText = document.getElementById("scanned-url-text");
    const blacklistReasonRow = document.getElementById("blacklist-reason-row");
    const blacklistReasonText = document.getElementById("blacklist-reason-text");
    const featuresTableBody = document.getElementById("features-table-body");
    const addToBlacklistQuick = document.getElementById("add-to-blacklist-quick");

    // Network Details Elements
    const netIpAddress = document.getElementById("net-ip-address");
    const netSslStatus = document.getElementById("net-ssl-status");
    const netSslIssuer = document.getElementById("net-ssl-issuer");
    const netSslExpiry = document.getElementById("net-ssl-expiry");

    // DOM Elements - Drag & Drop Model Uploader
    const dropZone = document.getElementById("drop-zone");
    const modelFileInput = document.getElementById("model-file-input");
    const uploadStatus = document.getElementById("upload-status");
    const uploadStatusText = document.getElementById("upload-status-text");

    // DOM Elements - Blacklist Manager
    const blacklistForm = document.getElementById("blacklist-form");
    const blacklistPattern = document.getElementById("blacklist-pattern");
    const blacklistReason = document.getElementById("blacklist-reason");
    const blacklistSearch = document.getElementById("blacklist-search");
    const blacklistTableBody = document.getElementById("blacklist-table-body");
    const blacklistEmpty = document.getElementById("blacklist-empty");

    // DOM Elements - Analytics
    const statTotalScans = document.getElementById("stat-total-scans");
    const statSafeScans = document.getElementById("stat-safe-scans");
    const statSuspiciousScans = document.getElementById("stat-suspicious-scans");
    const statPhishingScans = document.getElementById("stat-phishing-scans");
    const historyTableBody = document.getElementById("history-table-body");

    // Initialize Lucide Icons
    lucide.createIcons();

    // -------------------------------------------------------------
    // Helper Functions
    // -------------------------------------------------------------
    
    function showToast(message, type = "info") {
        toastMessage.textContent = message;
        
        toast.className = "toast"; // Reset
        if (type === "success") {
            toast.style.borderLeft = "4px solid var(--success)";
            toastIcon.setAttribute("data-lucide", "check-circle");
            toastIcon.style.color = "var(--success)";
        } else if (type === "error") {
            toast.style.borderLeft = "4px solid var(--danger)";
            toastIcon.setAttribute("data-lucide", "alert-circle");
            toastIcon.style.color = "var(--danger)";
        } else {
            toast.style.borderLeft = "4px solid var(--primary)";
            toastIcon.setAttribute("data-lucide", "info");
            toastIcon.style.color = "var(--primary)";
        }
        
        lucide.createIcons({ attrs: { class: 'btn-icon' } });
        toast.classList.remove("hidden");
        
        setTimeout(() => {
            toast.classList.add("hidden");
        }, 3500);
    }

    // Delay helper
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    // Checklist step status updater
    function updateStepStatus(stepId, state, text) {
        const iconWrapper = document.getElementById(`icon-${stepId}`);
        const textEl = document.getElementById(`status-${stepId}-text`);
        
        if (!iconWrapper || !textEl) return;
        
        // Reset classes
        iconWrapper.className = "diag-icon-wrapper";
        
        let iconMarkup = "";
        
        if (state === "pending") {
            iconWrapper.classList.add("step-pending");
            iconMarkup = '<i data-lucide="circle-dashed" class="diag-icon"></i>';
        } else if (state === "scanning") {
            iconWrapper.classList.add("step-scanning");
            iconMarkup = '<div class="loader diag-icon" style="width:14px; height:14px; border-width: 1.5px;"></div>';
        } else if (state === "success") {
            iconWrapper.classList.add("step-success");
            iconMarkup = '<i data-lucide="check" class="diag-icon"></i>';
        } else if (state === "warning") {
            iconWrapper.classList.add("step-warning");
            iconMarkup = '<i data-lucide="alert-triangle" class="diag-icon"></i>';
        } else if (state === "danger") {
            iconWrapper.classList.add("step-danger");
            iconMarkup = '<i data-lucide="x" class="diag-icon"></i>';
        }
        
        iconWrapper.innerHTML = iconMarkup;
        textEl.textContent = text;
        
        // Refresh icons inside wrappers
        lucide.createIcons({
            attrs: { class: 'diag-icon' }
        });
    }

    // Tab Navigation
    navButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            const targetTab = btn.getAttribute("data-tab");
            navButtons.forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            
            tabPanes.forEach(pane => {
                if (pane.id === `tab-${targetTab}`) {
                    pane.classList.add("active");
                } else {
                    pane.classList.remove("active");
                }
            });

            if (targetTab === "blacklist") {
                loadBlacklist();
            } else if (targetTab === "analytics") {
                loadAnalytics();
            }
        });
    });

    // Check System Engine Status
    async function checkEngineStatus() {
        try {
            const res = await fetch(`${API_BASE}/api/stats`);
            const data = await res.json();
            
            if (data.model_loaded) {
                engineBanner.classList.add("hidden");
                engineStatusText.textContent = "Engine Status: Machine Learning Model (Online)";
                enginePulse.className = "pulse-dot pulse-green";
                diagModelStatus.textContent = "Online (ML Engine)";
                diagModelStatus.className = "detail-value text-success";
            } else {
                engineBanner.classList.remove("hidden");
                engineStatusText.textContent = "Engine Status: Heuristics Analyzer (Active Fallback)";
                enginePulse.className = "pulse-dot pulse-orange";
                diagModelStatus.textContent = "Offline (Heuristics Active)";
                diagModelStatus.className = "detail-value text-orange";
            }
            diagBlacklistCount.textContent = `${data.blacklist_count || 0} entries`;
        } catch (err) {
            console.error("Failed to check engine status:", err);
            diagModelStatus.textContent = "Connection Error";
            diagModelStatus.className = "detail-value text-danger";
        }
    }

    checkEngineStatus();

    // -------------------------------------------------------------
    // URL Analyzer Tab (Active Diagnostic Checklist Animation)
    // -------------------------------------------------------------
    
    analyzerForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const urlToScan = urlInput.value.trim();
        if (!urlToScan) return;

        // Reset UI components
        analysisResult.classList.add("hidden");
        scanTerminal.classList.remove("hidden");
        
        // Set steps to pending
        updateStepStatus("dns", "pending", "Pending scan...");
        updateStepStatus("ssl", "pending", "Pending scan...");
        updateStepStatus("lexical", "pending", "Pending scan...");
        updateStepStatus("ml", "pending", "Pending scan...");
        
        // Disable search controls
        scanBtn.disabled = true;
        scanBtnText.textContent = "Scanning website...";
        scanLoader.classList.remove("hidden");

        try {
            // Start fetch immediately
            const fetchPromise = fetch(`${API_BASE}/api/analyze`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: urlToScan })
            });

            // 1. DNS Resolution Check
            updateStepStatus("dns", "scanning", "Querying name server for IP resolution...");
            await sleep(800);

            const res = await fetchPromise;
            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || "Analysis failed");
            }
            const data = await res.json();
            const net = data.network_diagnostics;

            if (net.dns_resolved) {
                updateStepStatus("dns", "success", `Domain IP resolved: ${net.ip_address}`);
            } else {
                updateStepStatus("dns", "danger", "DNS name resolution failed (Host offline)");
            }
            await sleep(600);

            // 2. SSL/TLS Audit
            updateStepStatus("ssl", "scanning", "Initializing TLS certificate handshake...");
            await sleep(800);

            if (net.ssl_active) {
                updateStepStatus("ssl", "success", `SSL Secure (Issuer: ${net.ssl_issuer})`);
            } else {
                updateStepStatus("ssl", "warning", `Warning: ${net.ssl_issuer}`);
            }
            await sleep(600);

            // 3. Lexical Features Assessment
            updateStepStatus("lexical", "scanning", "Parsing URL paths and computing feature parameters...");
            await sleep(700);
            updateStepStatus("lexical", "success", "Extracted 21 structural and lexical features");
            await sleep(500);

            // 4. ML Engine Classification
            updateStepStatus("ml", "scanning", "Analyzing threat patterns with Random Forest model...");
            await sleep(700);

            if (data.is_phishing) {
                updateStepStatus("ml", "danger", `Threat Detected: ${data.risk_level} (${data.risk_score}%)`);
            } else {
                updateStepStatus("ml", "success", `No Threat: ${data.risk_level} (${data.risk_score}%)`);
            }
            await sleep(400);

            // Show final diagnostics cards
            renderAnalysisResult(data);
            showToast("Diagnostics scan completed", "success");
            
        } catch (err) {
            console.error(err);
            updateStepStatus("dns", "danger", `Fatal scan error: ${err.message}`);
            showToast(err.message, "error");
        } finally {
            scanBtn.disabled = false;
            scanBtnText.textContent = "Analyze URL";
            scanLoader.classList.add("hidden");
        }
    });

    function renderAnalysisResult(data) {
        analysisResult.classList.remove("hidden");
        
        // 1. Update Gauge & Risk Score
        const score = data.risk_score;
        riskScoreValue.textContent = `${score}%`;
        
        gaugeFill.className.baseVal = ""; 
        if (score < 20) {
            gaugeFill.classList.add("gauge-fill-safe");
            riskLevelBadge.className = "level-badge level-safe";
        } else if (score < 75) {
            gaugeFill.classList.add("gauge-fill-warning");
            riskLevelBadge.className = "level-badge level-warning";
        } else {
            gaugeFill.classList.add("gauge-fill-danger");
            riskLevelBadge.className = "level-badge level-danger";
        }
        
        const offset = 125.6 - (score / 100) * 125.6;
        gaugeFill.style.strokeDashoffset = offset;
        
        // 2. Risk Badge & Description
        riskLevelBadge.textContent = data.risk_level;
        
        if (data.is_blacklisted) {
            riskDescription.textContent = "Banned Domain: This site matches your MySQL blacklist registry.";
            blacklistReasonRow.classList.remove("hidden");
            blacklistReasonText.textContent = data.blacklist_reason;
        } else {
            blacklistReasonRow.classList.add("hidden");
            if (score < 20) {
                riskDescription.textContent = "This website is classified as Safe. No anomalous characteristics detected.";
            } else if (score < 50) {
                riskDescription.textContent = "Low Risk. Contains few minor suspicious lexical parameters.";
            } else if (score < 75) {
                riskDescription.textContent = "Moderate Phishing Risk. Several suspicious indicators detected. Exercise caution.";
            } else {
                riskDescription.textContent = "HIGH THREAT DETECTION. Extracted structures strongly mimic spoofed layouts.";
            }
        }
        
        analysisMethodBadge.textContent = data.analysis_method;
        scannedUrlText.textContent = data.url;
        scannedUrlText.title = data.url;

        // 3. Render Network Diagnostics Box
        const net = data.network_diagnostics;
        netIpAddress.textContent = net.ip_address;
        
        if (net.ssl_active) {
            netSslStatus.textContent = "Secure (HTTPS)";
            netSslStatus.className = "detail-value text-success";
            netSslExpiry.textContent = `${net.ssl_expiry} (${net.ssl_days_remaining} days remaining)`;
        } else {
            netSslStatus.textContent = net.dns_resolved ? "Insecure (HTTP Only)" : "N/A";
            netSslStatus.className = "detail-value text-danger";
            netSslExpiry.textContent = "N/A";
        }
        netSslIssuer.textContent = net.ssl_issuer;
        netSslIssuer.title = net.ssl_issuer;
        
        // Quick Blacklist Link
        addToBlacklistQuick.onclick = () => {
            blacklistPattern.value = data.url.replace(/^https?:\/\//i, "").split('/')[0];
            blacklistReason.value = `Flagged in analyzer with ${score}% Phishing Risk`;
            showToast("Details pre-filled in Blacklist tab!", "info");
            
            const blacklistBtn = document.querySelector('[data-tab="blacklist"]');
            blacklistBtn.click();
        };

        // 4. Features Table
        featuresTableBody.innerHTML = "";
        
        data.features.forEach(f => {
            const tr = document.createElement("tr");
            
            const flagSpan = document.createElement("span");
            flagSpan.className = f.is_suspicious ? "feature-tag tag-suspicious" : "feature-tag tag-neutral";
            flagSpan.textContent = f.is_suspicious ? "SUSPICIOUS" : "NORMAL";
            
            let impactClass = "impact-neutral";
            if (f.is_suspicious) {
                if (f.impact.includes("High")) impactClass = "impact-high";
                else if (f.impact.includes("Medium")) impactClass = "impact-medium";
                else impactClass = "impact-low";
            }
            
            tr.innerHTML = `
                <td><strong>${f.label}</strong></td>
                <td><code>${f.value}</code></td>
                <td></td>
                <td class="${impactClass}">${f.is_suspicious ? f.impact : 'Neutral (0%)'}</td>
            `;
            
            tr.children[2].appendChild(flagSpan);
            featuresTableBody.appendChild(tr);
        });
    }

    // -------------------------------------------------------------
    // Hot-Reload Drag-and-Drop Model Uploader
    // -------------------------------------------------------------
    
    dropZone.addEventListener("click", () => modelFileInput.click());
    
    modelFileInput.addEventListener("change", (e) => {
        const file = e.target.files[0];
        if (file) handleModelUpload(file);
    });

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            dropZone.classList.add("dragover");
        }, false);
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            dropZone.classList.remove("dragover");
        }, false);
    });

    dropZone.addEventListener("drop", (e) => {
        const file = e.dataTransfer.files[0];
        if (file) handleModelUpload(file);
    });

    async function handleModelUpload(file) {
        if (!file.name.endsWith(".joblib")) {
            showToast("Only .joblib files are accepted!", "error");
            return;
        }

        uploadStatus.classList.remove("hidden");
        uploadStatusText.textContent = `Uploading ${file.name}...`;

        const formData = new FormData();
        formData.append("file", file);

        try {
            const res = await fetch(`${API_BASE}/api/upload-model`, {
                method: "POST",
                body: formData
            });

            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || "Upload failed");
            }

            const data = await res.json();
            showToast("Model uploaded and hot-reloaded successfully!", "success");
            checkEngineStatus(); 
            
        } catch (err) {
            console.error(err);
            showToast(`Upload Failed: ${err.message}`, "error");
        } finally {
            uploadStatus.classList.add("hidden");
            modelFileInput.value = ""; 
        }
    }

    // -------------------------------------------------------------
    // Blacklist Manager Tab
    // -------------------------------------------------------------
    
    blacklistForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const pattern = blacklistPattern.value.trim();
        const reason = blacklistReason.value.trim();
        
        if (!pattern || !reason) return;
        
        try {
            const res = await fetch(`${API_BASE}/api/blacklist`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url_pattern: pattern, reason: reason })
            });
            
            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || "Failed to add pattern");
            }
            
            showToast(`Banned pattern: ${pattern}`, "success");
            blacklistPattern.value = "";
            blacklistReason.value = "";
            loadBlacklist(); 
            checkEngineStatus();
        } catch (err) {
            console.error(err);
            showToast(err.message, "error");
        }
    });

    async function loadBlacklist(searchVal = "") {
        try {
            const url = searchVal 
                ? `${API_BASE}/api/blacklist?search=${encodeURIComponent(searchVal)}`
                : `${API_BASE}/api/blacklist`;
                
            const res = await fetch(url);
            const list = await res.json();
            renderBlacklist(list);
        } catch (err) {
            console.error("Failed to load blacklist:", err);
            showToast("Failed to connect to MySQL database", "error");
        }
    }

    function renderBlacklist(list) {
        blacklistTableBody.innerHTML = "";
        
        if (list.length === 0) {
            blacklistEmpty.classList.remove("hidden");
            return;
        }
        
        blacklistEmpty.classList.add("hidden");
        
        list.forEach(entry => {
            const tr = document.createElement("tr");
            const date = new Date(entry.date_added).toLocaleString();
            
            tr.innerHTML = `
                <td><code>${entry.url_pattern}</code></td>
                <td>${entry.reason}</td>
                <td><small>${date}</small></td>
                <td class="text-center">
                    <button class="btn btn-danger btn-sm delete-btn" data-id="${entry.id}">
                        <i data-lucide="trash-2" style="width:16px; height:16px"></i>
                    </button>
                </td>
            `;
            
            tr.querySelector(".delete-btn").addEventListener("click", async (e) => {
                const targetBtn = e.currentTarget;
                const entryId = targetBtn.getAttribute("data-id");
                
                if (confirm("Are you sure you want to remove this pattern from the blacklist?")) {
                    try {
                        const delRes = await fetch(`${API_BASE}/api/blacklist/${entryId}`, {
                            method: "DELETE"
                        });
                        
                        if (!delRes.ok) throw new Error("Delete failed");
                        
                        showToast("Pattern removed from blacklist", "success");
                        loadBlacklist(blacklistSearch.value.trim()); 
                        checkEngineStatus();
                    } catch (err) {
                        console.error(err);
                        showToast("Failed to remove item", "error");
                    }
                }
            });
            
            blacklistTableBody.appendChild(tr);
        });
        
        lucide.createIcons();
    }

    blacklistSearch.addEventListener("input", (e) => {
        loadBlacklist(e.target.value.trim());
    });

    // -------------------------------------------------------------
    // Security Analytics Tab
    // -------------------------------------------------------------
    
    async function loadAnalytics() {
        try {
            const [statsRes, historyRes] = await Promise.all([
                fetch(`${API_BASE}/api/stats`),
                fetch(`${API_BASE}/api/history`)
            ]);
            
            const stats = await statsRes.json();
            const history = await historyRes.json();
            
            renderAnalyticsCards(stats);
            renderHistoryTable(history);
            renderAnalyticsChart(stats);
        } catch (err) {
            console.error("Failed to load analytics:", err);
            showToast("Error loading analytics data", "error");
        }
    }

    function renderAnalyticsCards(stats) {
        statTotalScans.textContent = stats.total_scans || 0;
        statSafeScans.textContent = stats.safe_scans || 0;
        statSuspiciousScans.textContent = stats.suspicious_scans || 0;
        statPhishingScans.textContent = stats.phishing_scans || 0;
    }

    function renderHistoryTable(history) {
        historyTableBody.innerHTML = "";
        
        if (history.length === 0) {
            historyTableBody.innerHTML = `<tr><td colspan="4" class="text-center text-secondary">No scan history recorded.</td></tr>`;
            return;
        }
        
        history.forEach(item => {
            const tr = document.createElement("tr");
            const date = new Date(item.scan_date).toLocaleString();
            
            let levelClass = "level-safe";
            if (item.risk_level === "HIGH RISK" || item.risk_level === "PHISHING" || item.risk_level === "BLACKLISTED") {
                levelClass = "level-danger";
            } else if (item.risk_level !== "SAFE") {
                levelClass = "level-warning";
            }
            
            tr.innerHTML = `
                <td><code class="text-truncate" style="display:inline-block; max-width: 400px;" title="${item.url}">${item.url}</code></td>
                <td><strong>${item.risk_score}%</strong></td>
                <td><span class="level-badge ${levelClass}" style="padding:0.15rem 0.5rem; font-size: 0.75rem">${item.risk_level}</span></td>
                <td><small>${date}</small></td>
            `;
            
            historyTableBody.appendChild(tr);
        });
    }

    function renderAnalyticsChart(stats) {
        const ctx = document.getElementById("risk-chart").getContext("2d");
        
        if (riskChartInstance) {
            riskChartInstance.destroy();
        }
        
        const safeCount = stats.safe_scans || 0;
        const suspiciousCount = stats.suspicious_scans || 0;
        const phishingCount = stats.phishing_scans || 0;
        
        const hasData = (safeCount + suspiciousCount + phishingCount) > 0;
        
        const chartData = {
            labels: hasData ? ["Safe", "Suspicious", "Phishing"] : ["No Data Recorded"],
            datasets: [{
                data: hasData ? [safeCount, suspiciousCount, phishingCount] : [1],
                backgroundColor: hasData 
                    ? ["#10b981", "#f59e0b", "#ef4444"] 
                    : ["#e2e8f0"], 
                borderWidth: 2,
                borderColor: "#ffffff"
            }]
        };
        
        riskChartInstance = new Chart(ctx, {
            type: "doughnut",
            data: chartData,
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            font: { family: "'Inter', sans-serif", size: 12 },
                            color: "var(--text-primary)"
                        }
                    },
                    tooltip: {
                        enabled: hasData
                    }
                },
                cutout: "70%"
            }
        });
    }
});

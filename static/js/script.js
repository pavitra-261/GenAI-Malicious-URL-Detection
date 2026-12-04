/**
 * Generative AI-Powered Malicious URL Detection & Threat Analysis System
 * Frontend Client-Side Script
 */

document.addEventListener("DOMContentLoaded", function () {
    // 1. URL Scanner Form Handling & Scanning Animation
    const scanForm = document.getElementById("scan-form");
    const scanBtn = document.getElementById("scan-btn");
    const scanInput = document.getElementById("scan-input");

    if (scanForm && scanBtn && scanInput) {
        scanForm.addEventListener("submit", function (e) {
            const val = scanInput.value.trim();
            if (!val) {
                e.preventDefault();
                scanInput.focus();
                return;
            }

            // Show Scanning HUD State
            scanBtn.disabled = true;
            scanBtn.innerHTML = `
                <svg class="spinner" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="animation: spin 1s linear infinite;">
                    <circle cx="12" cy="12" r="10" stroke-opacity="0.25"></circle>
                    <path d="M12 2a10 10 0 0 1 10 10" stroke-linecap="round"></path>
                </svg>
                <span>ANALYZING THREAT...</span>
            `;
            scanInput.style.opacity = "0.7";
        });
    }

    // 2. Sample URL Quick Pick Buttons
    const sampleButtons = document.querySelectorAll(".sample-btn");
    sampleButtons.forEach(btn => {
        btn.addEventListener("click", function () {
            const url = this.getAttribute("data-url");
            if (scanInput && url) {
                scanInput.value = url;
                scanInput.focus();
                // Smooth scroll to scanner if needed
                scanInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        });
    });

    // 3. History Table Search & Filter
    const historySearch = document.getElementById("history-search");
    const historyTable = document.getElementById("history-table");
    const filterBtns = document.querySelectorAll(".filter-btn");

    if (historyTable) {
        let activeFilter = "all";

        function filterRows() {
            const query = historySearch ? historySearch.value.toLowerCase().trim() : "";
            const rows = historyTable.querySelectorAll("tbody tr");

            rows.forEach(row => {
                const url = row.getAttribute("data-url") || "";
                const pred = (row.getAttribute("data-prediction") || "").toLowerCase();
                const level = (row.getAttribute("data-level") || "").toLowerCase();

                const matchesQuery = !query || url.toLowerCase().includes(query) || pred.includes(query) || level.includes(query);
                
                let matchesFilter = true;
                if (activeFilter === "safe") {
                    matchesFilter = pred.includes("safe") || pred.includes("legitimate");
                } else if (activeFilter === "unsafe") {
                    matchesFilter = pred.includes("unsafe") || pred.includes("malicious") || pred.includes("phish");
                } else if (activeFilter === "high-risk") {
                    matchesFilter = level.includes("high") || level.includes("critical");
                }

                if (matchesQuery && matchesFilter) {
                    row.style.display = "";
                } else {
                    row.style.display = "none";
                }
            });
        }

        if (historySearch) {
            historySearch.addEventListener("input", filterRows);
        }

        filterBtns.forEach(btn => {
            btn.addEventListener("click", function () {
                filterBtns.forEach(b => b.classList.remove("active"));
                this.classList.add("active");
                activeFilter = this.getAttribute("data-filter");
                filterRows();
            });
        });
    }

    // 4. History Export Utilities
    const exportCsvBtn = document.getElementById("export-csv-btn");
    const exportJsonBtn = document.getElementById("export-json-btn");

    if (exportCsvBtn) {
        exportCsvBtn.addEventListener("click", function () {
            exportTableToCSV("url_scan_history.csv");
        });
    }

    if (exportJsonBtn) {
        exportJsonBtn.addEventListener("click", function () {
            exportTableToJSON("url_scan_history.json");
        });
    }

    // 5. Dashboard Charts (Chart.js Integration)
    const riskChartCanvas = document.getElementById("riskDistributionChart");
    if (riskChartCanvas && typeof Chart !== "undefined") {
        fetch("/api/stats")
            .then(res => res.json())
            .then(stats => {
                renderDashboardCharts(stats);
            })
            .catch(err => console.error("Error loading chart statistics:", err));
    }

    // 6. Confirmation Modal
    const clearHistoryBtn = document.getElementById("clear-history-trigger");
    const clearModal = document.getElementById("clear-modal");
    const cancelModalBtn = document.getElementById("cancel-modal-btn");

    if (clearHistoryBtn && clearModal) {
        clearHistoryBtn.addEventListener("click", () => {
            clearModal.style.display = "flex";
        });
    }

    if (cancelModalBtn && clearModal) {
        cancelModalBtn.addEventListener("click", () => {
            clearModal.style.display = "none";
        });
    }
});

// Helper: Export Table to CSV
function exportTableToCSV(filename) {
    const rows = document.querySelectorAll("#history-table tr");
    const csv = [];
    
    rows.forEach(row => {
        if (row.style.display !== "none") {
            const cols = row.querySelectorAll("th, td");
            const rowData = [];
            cols.forEach((col, idx) => {
                // Skip action button column (last column)
                if (idx < cols.length - 1) {
                    let text = col.innerText.replace(/"/g, '""').trim();
                    rowData.push(`"${text}"`);
                }
            });
            if (rowData.length > 0) {
                csv.push(rowData.join(","));
            }
        }
    });

    downloadFile(csv.join("\n"), filename, "text/csv;charset=utf-8;");
}

// Helper: Export Table to JSON
function exportTableToJSON(filename) {
    const rows = document.querySelectorAll("#history-table tbody tr");
    const data = [];
    
    rows.forEach(row => {
        if (row.style.display !== "none") {
            data.push({
                url: row.getAttribute("data-url"),
                prediction: row.getAttribute("data-prediction"),
                risk_level: row.getAttribute("data-level"),
                risk_score: row.getAttribute("data-score"),
                confidence: row.getAttribute("data-confidence"),
                scanned_at: row.getAttribute("data-date")
            });
        }
    });

    downloadFile(JSON.stringify(data, null, 2), filename, "application/json");
}

function downloadFile(content, fileName, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}

// Helper: Render Dashboard Charts using Chart.js
function renderDashboardCharts(stats) {
    const ctx = document.getElementById("riskDistributionChart").getContext("2d");
    
    const safeCount = stats.safe_count || stats.legitimate_count || 0;
    const unsafeCount = stats.unsafe_count || stats.malicious_count || 0;
    const otherCount = Math.max(0, stats.total_scans - safeCount - unsafeCount);

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Safe', 'Unsafe', 'Other'],
            datasets: [{
                data: [safeCount, unsafeCount, otherCount],
                backgroundColor: [
                    '#00ff9d',
                    '#ff0055',
                    '#ffb703'
                ],
                borderColor: '#111927',
                borderWidth: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#94a3b8',
                        font: { family: 'Inter', size: 12 }
                    }
                }
            },
            cutout: '70%'
        }
    });
}

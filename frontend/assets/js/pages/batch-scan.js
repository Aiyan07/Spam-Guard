import { api } from "../api.js";
import { clearChildren, csvEscapeCell, el, initShell, showToast, verdictBadge } from "../ui.js";

initShell("/batch-scan");

const batchTextarea = document.getElementById("batchTextarea");
const batchLineCount = document.getElementById("batchLineCount");
const csvFileInput = document.getElementById("csvFileInput");
const batchSaveHistory = document.getElementById("batchSaveHistory");
const runBatchBtn = document.getElementById("runBatchBtn");
const loadBatchSampleBtn = document.getElementById("loadBatchSampleBtn");
const clearBatchBtn = document.getElementById("clearBatchBtn");
const batchError = document.getElementById("batchError");

const batchResultsSection = document.getElementById("batchResultsSection");
const sumTotal = document.getElementById("sumTotal");
const sumSpam = document.getElementById("sumSpam");
const sumHam = document.getElementById("sumHam");
const sumUncertain = document.getElementById("sumUncertain");
const batchSearchInput = document.getElementById("batchSearchInput");
const batchVerdictFilter = document.getElementById("batchVerdictFilter");
const exportBatchCsvBtn = document.getElementById("exportBatchCsvBtn");
const batchResultsBody = document.getElementById("batchResultsBody");

let lastItems = [];

function parseLines() {
  return batchTextarea.value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function updateLineCount() {
  const lines = parseLines();
  batchLineCount.textContent = `${lines.length} messages queued (max 100)`;
  batchLineCount.style.color = lines.length > 100 ? "var(--danger)" : "var(--text-muted)";
}

function parseCsvRows(csvText) {
  const rows = [];
  let row = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    if (inQuotes) {
      if (ch === '"' && csvText[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cur);
      cur = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && csvText[i + 1] === "\n") i++;
      row.push(cur);
      rows.push(row);
      row = [];
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.length || row.length) {
    row.push(cur);
    rows.push(row);
  }
  return rows.filter((r) => r.some((c) => c.trim().length > 0));
}

function renderFilteredResults() {
  clearChildren(batchResultsBody);
  const query = batchSearchInput.value.trim().toLowerCase();
  const filter = batchVerdictFilter.value;

  const filtered = lastItems.filter((item) => {
    const verdict = item.status === "error" ? "error" : (item.result?.verdict || "");
    if (filter !== "all" && verdict !== filter) return false;
    if (query) {
      const textMatch = (item.message_preview || "").toLowerCase().includes(query);
      const reasonMatch = (item.result?.reasons || []).join(" ").toLowerCase().includes(query);
      if (!textMatch && !reasonMatch) return false;
    }
    return true;
  });

  if (!filtered.length) {
    batchResultsBody.appendChild(el("tr", {}, [
      el("td", { colspan: "5", style: "text-align:center;color:var(--text-muted);", textContent: "No matching items in current filter." }),
    ]));
    return;
  }

  for (const item of filtered) {
    const isErr = item.status === "error";
    const res = item.result;
    const badgeNode = isErr
      ? el("span", { className: "sg-badge sg-badge-neutral", textContent: "Invalid" })
      : verdictBadge(res.verdict);
    const confText = isErr ? "\u2014" : `${Number(res.confidence).toFixed(1)}%`;
    const detailText = isErr ? (item.error || "Invalid item") : ((res.reasons || []).slice(0, 3).join("; ") || res.scan_summary);

    batchResultsBody.appendChild(el("tr", {}, [
      el("td", { className: "mono", textContent: String(item.index + 1) }),
      el("td", {}, [badgeNode]),
      el("td", { className: "mono", textContent: confText }),
      el("td", { style: "max-width:340px;word-break:break-word;", textContent: item.message_preview }),
      el("td", { style: "font-size:0.83rem;color:var(--text-muted);", textContent: detailText }),
    ]));
  }
}

csvFileInput.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    const rows = parseCsvRows(text);
    if (!rows.length) {
      showToast("CSV file contained no rows.", "error");
      return;
    }
    const header = rows[0].map((h) => h.trim().toLowerCase());
    let colIdx = header.findIndex((h) => h === "text" || h === "message" || h === "v2" || h === "sms");
    let startRow = 1;
    if (colIdx === -1) {
      colIdx = 0;
      startRow = 0;
    }
    const messages = rows
      .slice(startRow)
      .map((r) => (r[colIdx] || "").replace(/\r?\n/g, " ").trim())
      .filter((m) => m.length > 0)
      .slice(0, 100);
    batchTextarea.value = messages.join("\n");
    updateLineCount();
    showToast(`Loaded ${messages.length} messages from CSV.`, "success");
  } catch (_) {
    showToast("Failed to read CSV file.", "error");
  }
});

runBatchBtn.addEventListener("click", async () => {
  const lines = batchTextarea.value.split(/\r?\n/);
  const nonEmpty = lines.filter((l) => l.trim().length > 0);
  if (!nonEmpty.length) {
    batchError.textContent = "Enter at least one message or upload a CSV file.";
    batchError.style.display = "block";
    return;
  }
  const payloadLines = nonEmpty.slice(0, 100);
  if (nonEmpty.length > 100) {
    showToast("Batch truncated to maximum 100 messages.", "info");
  }
  batchError.style.display = "none";
  runBatchBtn.disabled = true;
  runBatchBtn.textContent = "Scanning batch...";

  try {
    const res = await api.predictBatch(payloadLines, batchSaveHistory.checked);
    lastItems = res.items || [];
    sumTotal.textContent = String(res.summary.total);
    sumSpam.textContent = String(res.summary.spam_count);
    sumHam.textContent = String(res.summary.ham_count);
    sumUncertain.textContent = `${res.summary.uncertain_count} / ${res.summary.failed}`;
    batchResultsSection.style.display = "flex";
    renderFilteredResults();
    showToast(`Processed ${res.summary.succeeded} messages.`, "success");
  } catch (err) {
    batchError.textContent = err.message || "Batch scan failed.";
    batchError.style.display = "block";
  } finally {
    runBatchBtn.disabled = false;
    runBatchBtn.textContent = "Run Batch Scan";
  }
});

loadBatchSampleBtn.addEventListener("click", () => {
  batchTextarea.value = [
    "URGENT! Your bank account is blocked. Verify OTP 847291 immediately at http://bit.ly/bank-kyc",
    "Hey bro, are we still meeting for lunch at 1pm?",
    "USPS: Your package cannot be delivered due to unpaid $2.99 fee. Visit https://usps-redeliver.top",
    "Your HDFC Bank OTP for transaction of Rs 1,250 is 492817. Do not share it with anyone.",
    "Part time job! Earn Rs 5000 daily liking YouTube videos. WhatsApp 9876543210 now.",
  ].join("\n");
  updateLineCount();
});

clearBatchBtn.addEventListener("click", () => {
  batchTextarea.value = "";
  csvFileInput.value = "";
  batchError.style.display = "none";
  batchResultsSection.style.display = "none";
  lastItems = [];
  updateLineCount();
});

exportBatchCsvBtn.addEventListener("click", () => {
  if (!lastItems.length) return;
  const header = ["index", "status", "verdict", "confidence_pct", "spam_probability", "message_preview", "reasons"];
  const lines = [header.join(",")];
  for (const it of lastItems) {
    const r = it.result;
    lines.push([
      it.index + 1,
      csvEscapeCell(it.status),
      csvEscapeCell(r ? r.normalized_label : "Error"),
      r ? r.confidence : "",
      r ? r.spam_probability : "",
      csvEscapeCell(it.message_preview),
      csvEscapeCell(r ? (r.reasons || []).join("; ") : (it.error || "")),
    ].join(","));
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "spamguard-batch-results.csv";
  a.click();
  URL.revokeObjectURL(url);
});

batchTextarea.addEventListener("input", updateLineCount);
batchSearchInput.addEventListener("input", renderFilteredResults);
batchVerdictFilter.addEventListener("change", renderFilteredResults);
updateLineCount();

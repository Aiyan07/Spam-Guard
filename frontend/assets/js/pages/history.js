import { api } from "../api.js";
import { clearChildren, confirmAction, el, formatUtcShort, initShell, openInfoModal, showToast, verdictBadge } from "../ui.js";

initShell("/history");

const histSearch = document.getElementById("histSearch");
const histVerdict = document.getElementById("histVerdict");
const histFrom = document.getElementById("histFrom");
const histTo = document.getElementById("histTo");
const applyFiltersBtn = document.getElementById("applyFiltersBtn");
const resetFiltersBtn = document.getElementById("resetFiltersBtn");
const histCountLabel = document.getElementById("histCountLabel");
const historyTableBody = document.getElementById("historyTableBody");
const historyEmpty = document.getElementById("historyEmpty");
const selectAllCheckbox = document.getElementById("selectAllCheckbox");
const bulkDeleteBtn = document.getElementById("bulkDeleteBtn");
const clearAllHistoryBtn = document.getElementById("clearAllHistoryBtn");
const exportCsvLink = document.getElementById("exportCsvLink");

const selectedIds = new Set();

function currentParams() {
  return {
    q: histSearch.value.trim(),
    verdict: histVerdict.value,
    date_from: histFrom.value,
    date_to: histTo.value,
    limit: 100,
  };
}

function updateBulkBtn() {
  const count = selectedIds.size;
  bulkDeleteBtn.disabled = count === 0;
  bulkDeleteBtn.textContent = `Delete selected (${count})`;
}

async function openRecordDetails(id) {
  try {
    const rec = await api.getHistoryRecord(id);
    const body = el("div", { className: "sg-stack", style: "gap:12px;" }, [
      el("div", { style: "display:flex;align-items:center;gap:10px;flex-wrap:wrap;" }, [
        verdictBadge(rec.verdict),
        el("span", { className: "mono", style: "font-size:0.84rem;", textContent: `Confidence: ${Number(rec.confidence).toFixed(1)}%` }),
        el("span", { className: "mono", style: "font-size:0.80rem;color:var(--text-muted);", textContent: formatUtcShort(rec.created_at) }),
      ]),
      el("div", {}, [
        el("div", { className: "sg-label", textContent: "Full message" }),
        el("div", { className: "sg-alert", style: "white-space:pre-wrap;word-break:break-word;", textContent: rec.message }),
      ]),
      el("div", { className: "sg-meta-row" }, [
        el("span", { textContent: `Spam prob: ${(rec.spam_probability * 100).toFixed(1)}%` }),
        el("span", { textContent: `Model: ${rec.model_version}` }),
        el("span", { textContent: `Type: ${rec.scan_type}` }),
      ]),
      el("div", {}, [
        el("div", { className: "sg-label", textContent: "Reasons" }),
        el("div", { style: "font-size:0.86rem;color:var(--text-muted);", textContent: (rec.reasons || []).join("; ") || "None recorded" }),
      ]),
      rec.extracted_urls?.length
        ? el("div", {}, [
            el("div", { className: "sg-label", textContent: "Extracted URLs" }),
            el("div", { className: "mono", style: "font-size:0.80rem;word-break:break-all;", textContent: rec.extracted_urls.join(", ") }),
          ])
        : null,
    ]);
    openInfoModal(`Scan Record`, body);
  } catch (err) {
    showToast(err.message || "Could not load record details.", "error");
  }
}

async function loadHistory() {
  const params = currentParams();
  exportCsvLink.href = api.historyExportUrl(params);
  selectedIds.clear();
  selectAllCheckbox.checked = false;
  updateBulkBtn();

  try {
    const res = await api.listHistory(params);
    clearChildren(historyTableBody);
    histCountLabel.textContent = `${res.total} record(s) found`;

    if (!res.items.length) {
      historyEmpty.style.display = "block";
      return;
    }
    historyEmpty.style.display = "none";

    for (const item of res.items) {
      const cb = el("input", {
        type: "checkbox",
        "aria-label": `Select record ${item.id}`,
      });
      cb.addEventListener("change", () => {
        if (cb.checked) selectedIds.add(item.id);
        else selectedIds.delete(item.id);
        updateBulkBtn();
      });

      const viewBtn = el("button", {
        type: "button",
        className: "sg-btn sg-btn-secondary sg-btn-sm",
        textContent: "View",
        onClick: () => openRecordDetails(item.id),
      });

      const delBtn = el("button", {
        type: "button",
        className: "sg-btn sg-btn-ghost sg-btn-sm",
        style: "color:var(--danger);",
        textContent: "Delete",
        onClick: async () => {
          const ok = await confirmAction({
            title: "Delete scan record?",
            message: "This record will be permanently removed from the SQLite database.",
            confirmLabel: "Delete",
          });
          if (!ok) return;
          await api.deleteHistoryRecord(item.id);
          showToast("Record deleted.", "success");
          loadHistory();
        },
      });

      historyTableBody.appendChild(el("tr", { "data-id": item.id }, [
        el("td", {}, [cb]),
        el("td", { className: "mono", style: "white-space:nowrap;font-size:0.80rem;", textContent: formatUtcShort(item.created_at) }),
        el("td", {}, [verdictBadge(item.verdict)]),
        el("td", { className: "mono", textContent: `${Number(item.confidence).toFixed(1)}%` }),
        el("td", { style: "max-width:340px;word-break:break-word;", textContent: item.message_preview }),
        el("td", { className: "mono", style: "font-size:0.78rem;", textContent: item.scan_type }),
        el("td", {}, [el("div", { className: "sg-actions", style: "gap:6px;" }, [viewBtn, delBtn])]),
      ]));
    }
  } catch (err) {
    histCountLabel.textContent = "Failed to load history";
    showToast(err.message || "Error loading history.", "error");
  }
}

selectAllCheckbox.addEventListener("change", () => {
  const checked = selectAllCheckbox.checked;
  historyTableBody.querySelectorAll("tr").forEach((tr) => {
    const id = tr.getAttribute("data-id");
    const cb = tr.querySelector('input[type="checkbox"]');
    if (cb && id) {
      cb.checked = checked;
      if (checked) selectedIds.add(id);
      else selectedIds.delete(id);
    }
  });
  updateBulkBtn();
});

bulkDeleteBtn.addEventListener("click", async () => {
  const ids = Array.from(selectedIds);
  if (!ids.length) return;
  const ok = await confirmAction({
    title: `Delete ${ids.length} selected records?`,
    message: "Selected records will be permanently removed from the SQLite database.",
    confirmLabel: `Delete (${ids.length})`,
  });
  if (!ok) return;
  try {
    const res = await api.bulkDeleteHistory(ids);
    showToast(`Deleted ${res.deleted_count} records.`, "success");
    loadHistory();
  } catch (err) {
    showToast(err.message || "Bulk delete failed.", "error");
  }
});

clearAllHistoryBtn.addEventListener("click", async () => {
  const ok = await confirmAction({
    title: "Clear all scan history?",
    message: "This permanently deletes every scan record in the SQLite database and resets Analytics.",
    confirmLabel: "Clear all history",
  });
  if (!ok) return;
  try {
    const res = await api.clearHistory();
    showToast(`Cleared ${res.deleted_count} records.`, "success");
    loadHistory();
  } catch (err) {
    showToast(err.message || "Clear history failed.", "error");
  }
});

applyFiltersBtn.addEventListener("click", loadHistory);
resetFiltersBtn.addEventListener("click", () => {
  histSearch.value = "";
  histVerdict.value = "all";
  histFrom.value = "";
  histTo.value = "";
  loadHistory();
});
histSearch.addEventListener("keydown", (e) => {
  if (e.key === "Enter") loadHistory();
});

loadHistory();

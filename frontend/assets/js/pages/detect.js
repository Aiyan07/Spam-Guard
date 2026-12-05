import { api } from "../api.js";
import { clearChildren, el, formatUtcShort, initShell, showToast, verdictBadge } from "../ui.js";

initShell("/detect");

const messageInput = document.getElementById("messageInput");
const textareaWrap = document.getElementById("textareaWrap");
const charWordCount = document.getElementById("charWordCount");
const pasteBtn = document.getElementById("pasteBtn");
const clearBtn = document.getElementById("clearBtn");
const checkBtn = document.getElementById("checkBtn");
const checkBtnSpinner = document.getElementById("checkBtnSpinner");
const checkBtnText = document.getElementById("checkBtnText");
const scanningPulse = document.getElementById("scanningPulse");
const errorBox = document.getElementById("errorBox");

const resultCard = document.getElementById("resultCard");
const resultBadge = document.getElementById("resultBadge");
const resultTitle = document.getElementById("resultTitle");
const confidenceValue = document.getElementById("confidenceValue");
const progressBar = document.getElementById("progressBar");
const scanSummary = document.getElementById("scanSummary");
const probMeta = document.getElementById("probMeta");
const spamProbVal = document.getElementById("spamProbVal");
const mlProbVal = document.getElementById("mlProbVal");
const ruleScoreVal = document.getElementById("ruleScoreVal");
const modelVerVal = document.getElementById("modelVerVal");
const reasonsSection = document.getElementById("reasonsSection");
const reasonsList = document.getElementById("reasonsList");
const urlsSection = document.getElementById("urlsSection");
const extractedUrlsList = document.getElementById("extractedUrlsList");
const recentPreviewList = document.getElementById("recentPreviewList");
const recentPreviewEmpty = document.getElementById("recentPreviewEmpty");

let isScanning = false;
let latestInsertedId = null;

function updateCounts() {
  const val = messageInput.value;
  const chars = val.length;
  const words = val.trim() ? val.trim().split(/\s+/).length : 0;
  charWordCount.textContent = `${chars} / 2000 chars \u2022 ${words} words`;
}

function setScanningState(active) {
  isScanning = active;
  checkBtn.disabled = active;
  checkBtnSpinner.style.display = active ? "inline-block" : "none";
  checkBtnText.textContent = active ? "Analyzing..." : "Check Message";
  scanningPulse.style.display = active ? "inline-flex" : "none";
  textareaWrap.classList.toggle("is-scanning", active);
}

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.style.display = "block";
}

function hideError() {
  errorBox.style.display = "none";
  errorBox.textContent = "";
}

function renderResult(data) {
  // Explicit normalized verdict handling — never substring match "Not Spam"
  const verdict = (data.verdict || "").toLowerCase();
  const stateClass = verdict === "spam" ? "is-spam" : verdict === "ham" ? "is-ham" : "is-uncertain";

  resultCard.className = `sg-verdict-card ${stateClass}`;
  void resultCard.offsetWidth;
  resultCard.classList.add("is-entering");

  resultBadge.className = `sg-badge ${
    verdict === "spam" ? "sg-badge-spam" : verdict === "ham" ? "sg-badge-ham" : "sg-badge-uncertain"
  }`;
  resultBadge.textContent = verdict === "spam"
    ? "Threat Indicator Detected"
    : verdict === "ham"
      ? "Low Risk Pattern"
      : "Requires Manual Review";

  resultTitle.className = `sg-verdict-title ${stateClass}`;
  resultTitle.textContent = data.normalized_label || (verdict === "spam" ? "Spam" : verdict === "ham" ? "Not Spam" : "Uncertain");

  const conf = Number(data.confidence ?? 0);
  confidenceValue.textContent = `${conf.toFixed(1)}%`;

  progressBar.className = `sg-bar-fill ${stateClass}`;
  progressBar.style.width = "0%";
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      progressBar.style.width = `${Math.max(2, Math.min(100, conf))}%`;
    });
  });

  scanSummary.textContent = data.scan_summary || "";
  probMeta.style.display = "flex";
  spamProbVal.textContent = `Spam prob: ${(Number(data.spam_probability) * 100).toFixed(1)}%`;
  mlProbVal.textContent = `ML prob: ${(Number(data.ml_probability) * 100).toFixed(1)}%`;
  ruleScoreVal.textContent = `Rule score: ${(Number(data.rule_score) * 100).toFixed(0)}%`;
  modelVerVal.textContent = `Model: ${data.model_version || "v3"}`;

  // Reasons & indicators (strictly DOM textContent, zero innerHTML)
  clearChildren(reasonsList);
  const indicators = Array.isArray(data.indicators) ? data.indicators : [];
  const benign = Array.isArray(data.benign_signals) ? data.benign_signals : [];
  const reasons = Array.isArray(data.reasons) ? data.reasons : [];

  if (indicators.length || benign.length || reasons.length) {
    reasonsSection.style.display = "block";
    for (const b of benign) {
      reasonsList.appendChild(el("li", { className: "sg-reason-item" }, [
        el("span", { textContent: b.label }),
        el("span", { className: "sg-badge sg-badge-ham", textContent: "safe context" }),
      ]));
    }
    for (const ind of indicators) {
      const badgeCls = ind.severity === "high" ? "sg-badge-spam" : ind.severity === "medium" ? "sg-badge-uncertain" : "sg-badge-neutral";
      reasonsList.appendChild(el("li", { className: "sg-reason-item" }, [
        el("div", {}, [
          el("div", { textContent: ind.label }),
          ind.evidence ? el("div", { className: "mono", style: "font-size:0.75rem;color:var(--text-muted);margin-top:2px;", textContent: `Observed: ${ind.evidence}` }) : null,
        ]),
        el("span", { className: `sg-badge ${badgeCls}`, textContent: ind.severity }),
      ]));
    }
    if (!indicators.length && !benign.length) {
      for (const r of reasons) {
        reasonsList.appendChild(el("li", { className: "sg-reason-item" }, [el("span", { textContent: r })]));
      }
    }
  } else {
    reasonsSection.style.display = "none";
  }

  // Extracted URLs — never make untrusted external links directly clickable; link to internal Link Inspector
  clearChildren(extractedUrlsList);
  const urls = Array.isArray(data.extracted_urls) ? data.extracted_urls : [];
  if (urls.length) {
    urlsSection.style.display = "block";
    for (const u of urls) {
      extractedUrlsList.appendChild(el("div", { className: "sg-reason-item", style: "align-items:center;" }, [
        el("span", { className: "mono", style: "font-size:0.80rem;word-break:break-all;", textContent: u }),
        el("a", {
          href: `/link-inspector?url=${encodeURIComponent(u)}`,
          className: "sg-btn sg-btn-secondary sg-btn-sm",
          textContent: "Inspect URL",
        }),
      ]));
    }
  } else {
    urlsSection.style.display = "none";
  }
}

async function refreshRecentPreview() {
  try {
    const res = await api.listHistory({ limit: 4 });
    clearChildren(recentPreviewList);
    if (!res.items || !res.items.length) {
      recentPreviewEmpty.style.display = "block";
      return;
    }
    recentPreviewEmpty.style.display = "none";
    for (const item of res.items) {
      const isNew = latestInsertedId && item.id === latestInsertedId;
      recentPreviewList.appendChild(el("div", { className: `sg-history-row ${isNew ? "is-new" : ""}` }, [
        el("div", { style: "min-width:0;flex:1;" }, [
          el("div", { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap;" }, [
            verdictBadge(item.verdict),
            el("span", { className: "mono", style: "font-size:0.78rem;color:var(--text-muted);", textContent: `${Number(item.confidence).toFixed(1)}%` }),
            el("span", { style: "font-size:0.78rem;color:var(--text-muted);", textContent: formatUtcShort(item.created_at) }),
          ]),
          el("div", { style: "margin-top:6px;font-size:0.87rem;word-break:break-word;", textContent: item.message_preview }),
        ]),
      ]));
    }
    latestInsertedId = null;
  } catch (_) {
    // Non-fatal if preview fails
  }
}

async function runCheck() {
  if (isScanning) return;
  const text = messageInput.value.trim();
  if (!text) {
    showError("Please enter or paste a message before scanning.");
    messageInput.focus();
    return;
  }
  hideError();
  setScanningState(true);
  try {
    const data = await api.predict(text, true);
    latestInsertedId = data.id || null;
    renderResult(data);
    await refreshRecentPreview();
  } catch (err) {
    showError(err.message || "Unable to reach SpamGuard prediction endpoint.");
  } finally {
    setScanningState(false);
  }
}

function resetDetector() {
  messageInput.value = "";
  updateCounts();
  hideError();
  resultCard.className = "sg-verdict-card";
  resultBadge.className = "sg-badge sg-badge-neutral";
  resultBadge.textContent = "Awaiting Input";
  resultTitle.className = "sg-verdict-title";
  resultTitle.textContent = "No scan run yet";
  confidenceValue.textContent = "\u2014";
  progressBar.className = "sg-bar-fill";
  progressBar.style.width = "0%";
  scanSummary.textContent = "Submit a message to view the calibrated probability, triggered indicators, and extracted URLs.";
  probMeta.style.display = "none";
  reasonsSection.style.display = "none";
  urlsSection.style.display = "none";
  messageInput.focus();
}

pasteBtn.addEventListener("click", async () => {
  try {
    const clip = await navigator.clipboard.readText();
    if (!clip) {
      showToast("Clipboard is empty.");
      return;
    }
    messageInput.value = clip.slice(0, 2000);
    updateCounts();
    hideError();
    showToast("Pasted from clipboard.", "success");
  } catch (_) {
    showToast("Clipboard access denied by browser. Use Ctrl+V inside the box.", "error");
  }
});

clearBtn.addEventListener("click", resetDetector);
checkBtn.addEventListener("click", runCheck);
messageInput.addEventListener("input", updateCounts);
messageInput.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    runCheck();
  }
});

document.querySelectorAll("#sampleLibrary .sg-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    messageInput.value = btn.getAttribute("data-sample") || "";
    updateCounts();
    hideError();
    messageInput.focus();
  });
});

updateCounts();
refreshRecentPreview();

const preSample = new URLSearchParams(window.location.search).get("sample");
if (preSample) {
  messageInput.value = preSample.slice(0, 2000);
  updateCounts();
  messageInput.focus();
}

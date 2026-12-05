import { api } from "../api.js";
import { clearChildren, el, initShell } from "../ui.js";

initShell("/link-inspector");

const urlInput = document.getElementById("urlInput");
const inspectBtn = document.getElementById("inspectBtn");
const clearUrlBtn = document.getElementById("clearUrlBtn");
const linkError = document.getElementById("linkError");
const linkResultSection = document.getElementById("linkResultSection");
const linkRiskBadge = document.getElementById("linkRiskBadge");
const linkDomainTitle = document.getElementById("linkDomainTitle");
const linkRiskScore = document.getElementById("linkRiskScore");
const metaHttps = document.getElementById("metaHttps");
const metaIp = document.getElementById("metaIp");
const metaShort = document.getElementById("metaShort");
const metaObf = document.getElementById("metaObf");
const linkSignalsList = document.getElementById("linkSignalsList");
const reputationBox = document.getElementById("reputationBox");
const linkWarningsBox = document.getElementById("linkWarningsBox");
const linkDisclaimer = document.getElementById("linkDisclaimer");

function renderLinkResult(data) {
  linkResultSection.style.display = "flex";
  const lvl = data.risk_level || "low";
  linkRiskBadge.className = `sg-badge ${
    lvl === "high" ? "sg-badge-spam" : lvl === "medium" ? "sg-badge-uncertain" : "sg-badge-ham"
  }`;
  linkRiskBadge.textContent = lvl === "high" ? "High Structural Risk" : lvl === "medium" ? "Moderate Structural Risk" : "Low Structural Risk";
  linkDomainTitle.textContent = data.domain;
  linkRiskScore.textContent = `${data.risk_score} / 100`;

  metaHttps.textContent = data.is_https ? "HTTPS" : "HTTP (Unencrypted)";
  metaIp.textContent = data.is_ip_based ? "Yes (Raw IP)" : "No";
  metaShort.textContent = data.is_shortened ? "Yes (Shortener)" : "No";
  metaObf.textContent = (data.has_punycode || data.has_userinfo) ? "Detected" : "None";

  clearChildren(linkSignalsList);
  for (const sig of data.signals || []) {
    const cls = sig.severity === "high"
      ? "sg-badge-spam"
      : sig.severity === "medium"
        ? "sg-badge-uncertain"
        : sig.severity === "low"
          ? "sg-badge-neutral"
          : "sg-badge-teal";
    linkSignalsList.appendChild(el("li", { className: "sg-reason-item" }, [
      el("div", {}, [
        el("div", { textContent: sig.label }),
        el("div", { style: "font-size:0.78rem;color:var(--text-muted);margin-top:2px;", textContent: sig.detail }),
      ]),
      el("span", { className: `sg-badge ${cls}`, textContent: sig.severity }),
    ]));
  }

  const rep = data.reputation || {};
  reputationBox.className = `sg-alert ${
    rep.status === "phishing" ? "sg-alert-danger" : rep.status === "unconfigured" || rep.status === "unavailable" ? "sg-alert-warning" : ""
  }`;
  reputationBox.textContent = `${rep.provider || "Reputation"} (${rep.status || "unknown"}): ${rep.message || ""}`;

  if (data.warnings?.length) {
    linkWarningsBox.style.display = "block";
    linkWarningsBox.textContent = data.warnings.join(" ");
  } else {
    linkWarningsBox.style.display = "none";
  }

  linkDisclaimer.textContent = data.disclaimer || "";
}

async function runInspect() {
  const url = urlInput.value.trim();
  if (!url) {
    linkError.textContent = "Please enter a URL to inspect.";
    linkError.style.display = "block";
    return;
  }
  linkError.style.display = "none";
  inspectBtn.disabled = true;
  inspectBtn.textContent = "Inspecting...";
  try {
    const data = await api.inspectLink(url);
    renderLinkResult(data);
  } catch (err) {
    linkError.textContent = err.message || "Invalid URL or inspection failed.";
    linkError.style.display = "block";
    linkResultSection.style.display = "none";
  } finally {
    inspectBtn.disabled = false;
    inspectBtn.textContent = "Inspect URL";
  }
}

inspectBtn.addEventListener("click", runInspect);
urlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    runInspect();
  }
});
clearUrlBtn.addEventListener("click", () => {
  urlInput.value = "";
  linkError.style.display = "none";
  linkResultSection.style.display = "none";
  urlInput.focus();
});

document.querySelectorAll("#linkSamples .sg-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    urlInput.value = btn.getAttribute("data-url") || "";
    runInspect();
  });
});

// Support ?url=... query param from Detector extracted URL links
const preUrl = new URLSearchParams(window.location.search).get("url");
if (preUrl) {
  urlInput.value = preUrl;
  runInspect();
}

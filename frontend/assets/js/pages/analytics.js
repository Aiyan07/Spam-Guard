import { api } from "../api.js";
import { clearChildren, el, initShell, showToast } from "../ui.js";

initShell("/analytics");

const analyticsEmpty = document.getElementById("analyticsEmpty");
const analyticsContent = document.getElementById("analyticsContent");
const kpiTotal = document.getElementById("kpiTotal");
const kpiSpam = document.getElementById("kpiSpam");
const kpiSpamPct = document.getElementById("kpiSpamPct");
const kpiHam = document.getElementById("kpiHam");
const kpiHamPct = document.getElementById("kpiHamPct");
const kpiUncertain = document.getElementById("kpiUncertain");
const kpiAvgConf = document.getElementById("kpiAvgConf");
const distBar = document.getElementById("distBar");
const distLegend = document.getElementById("distLegend");
const categoriesChart = document.getElementById("categoriesChart");
const dailyTrendsChart = document.getElementById("dailyTrendsChart");
const analyticsNote = document.getElementById("analyticsNote");
const refreshAnalyticsBtn = document.getElementById("refreshAnalyticsBtn");

async function loadAnalytics() {
  try {
    const data = await api.analyticsSummary();
    if (!data.total_analyzed) {
      analyticsEmpty.style.display = "block";
      analyticsContent.style.display = "none";
      return;
    }
    analyticsEmpty.style.display = "none";
    analyticsContent.style.display = "flex";

    kpiTotal.textContent = String(data.total_analyzed);
    kpiSpam.textContent = String(data.spam_count);
    kpiSpamPct.textContent = `${data.spam_percentage.toFixed(1)}% of scans`;
    kpiHam.textContent = String(data.ham_count);
    kpiHamPct.textContent = `${data.ham_percentage.toFixed(1)}% of scans`;
    kpiUncertain.textContent = String(data.uncertain_count);
    kpiAvgConf.textContent = `Avg confidence: ${data.avg_confidence.toFixed(1)}%`;

    // Stacked distribution bar
    clearChildren(distBar);
    clearChildren(distLegend);
    const segments = [
      { label: "Spam", pct: data.spam_percentage, color: "var(--danger)" },
      { label: "Not Spam", pct: data.ham_percentage, color: "var(--safe)" },
      { label: "Uncertain", pct: data.uncertain_percentage, color: "var(--warning)" },
    ];
    for (const seg of segments) {
      if (seg.pct > 0) {
        distBar.appendChild(el("div", {
          style: `width:${seg.pct}%;background:${seg.color};height:100%;`,
          title: `${seg.label}: ${seg.pct.toFixed(1)}%`,
        }));
      }
      distLegend.appendChild(el("span", { textContent: `${seg.label}: ${seg.pct.toFixed(1)}%` }));
    }

    // Categories chart
    clearChildren(categoriesChart);
    if (!data.top_categories?.length) {
      categoriesChart.appendChild(el("p", { style: "font-size:0.86rem;", textContent: "No triggered rule categories recorded yet." }));
    } else {
      const maxCat = Math.max(...data.top_categories.map((c) => c.count), 1);
      for (const c of data.top_categories) {
        const pct = Math.round((c.count / maxCat) * 100);
        categoriesChart.appendChild(el("div", { className: "sg-bar-chart-row" }, [
          el("span", { className: "mono", style: "font-size:0.78rem;", textContent: c.category }),
          el("div", { className: "sg-bar-track", style: "margin:0;height:9px;" }, [
            el("div", { style: `width:${pct}%;height:100%;background:var(--accent);border-radius:999px;` }),
          ]),
          el("span", { className: "mono", style: "text-align:right;", textContent: String(c.count) }),
        ]));
      }
    }

    // Daily trends chart
    clearChildren(dailyTrendsChart);
    const maxDay = Math.max(...(data.daily_trends || []).map((d) => d.total), 1);
    for (const day of data.daily_trends || []) {
      const wSpam = (day.spam / maxDay) * 100;
      const wHam = (day.ham / maxDay) * 100;
      const wUnc = (day.uncertain / maxDay) * 100;
      dailyTrendsChart.appendChild(el("div", { className: "sg-bar-chart-row" }, [
        el("span", { className: "mono", style: "font-size:0.78rem;", textContent: day.date }),
        el("div", { style: "height:12px;background:var(--surface-subtle);border:1px solid var(--border);border-radius:999px;overflow:hidden;display:flex;" }, [
          wSpam > 0 ? el("div", { style: `width:${wSpam}%;background:var(--danger);height:100%;` }) : null,
          wHam > 0 ? el("div", { style: `width:${wHam}%;background:var(--safe);height:100%;` }) : null,
          wUnc > 0 ? el("div", { style: `width:${wUnc}%;background:var(--warning);height:100%;` }) : null,
        ]),
        el("span", { className: "mono", style: "text-align:right;", textContent: String(day.total) }),
      ]));
    }

    analyticsNote.textContent = data.note;
  } catch (err) {
    showToast(err.message || "Could not load analytics.", "error");
  }
}

refreshAnalyticsBtn.addEventListener("click", loadAnalytics);
loadAnalytics();

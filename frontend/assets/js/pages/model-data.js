import { api } from "../api.js";
import { clearChildren, el, formatUtcShort, initShell, showToast } from "../ui.js";

initShell("/model-data");

const mdVersion = document.getElementById("mdVersion");
const thresholdScaleBar = document.getElementById("thresholdScaleBar");
const thresholdLegend = document.getElementById("thresholdLegend");
const thresholdExplain = document.getElementById("thresholdExplain");
const modelSpecsGrid = document.getElementById("modelSpecsGrid");
const testMetricsGrid = document.getElementById("testMetricsGrid");
const confusionMatrixWrap = document.getElementById("confusionMatrixWrap");
const metricBarsWrap = document.getElementById("metricBarsWrap");
const modelBenchChart = document.getElementById("modelBenchChart");
const perSourceChart = document.getElementById("perSourceChart");
const perSourceTableWrap = document.getElementById("perSourceTableWrap");
const comparisonTableWrap = document.getElementById("comparisonTableWrap");
const datasetBalanceChart = document.getElementById("datasetBalanceChart");
const datasetsCardsGrid = document.getElementById("datasetsCardsGrid");
const limitationsList = document.getElementById("limitationsList");

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== null && text !== undefined) {
    node.textContent = String(text);
  }
  return node;
}

function statTile(label, value, sub = "", valueClass = "") {
  return el("div", { className: "sg-stat" }, [
    el("div", { className: "sg-stat-label", textContent: label }),
    el("div", { className: `sg-stat-value ${valueClass}`.trim(), style: "font-size:1.15rem;", textContent: value }),
    sub ? el("div", { className: "sg-stat-sub", textContent: sub }) : null,
  ]);
}

function pct(v) {
  return typeof v === "number" ? `${(v * 100).toFixed(2)}%` : "\u2014";
}

function renderThresholdScale(thr, decidedAcc) {
  clearChildren(thresholdScaleBar);
  if (thresholdLegend) clearChildren(thresholdLegend);
  const lo = Math.round((thr.low_threshold ?? 0.35) * 100);
  const hi = Math.round((thr.high_threshold ?? 0.65) * 100);
  const mid = hi - lo;
  const rem = 100 - hi;

  thresholdScaleBar.appendChild(el("div", {
    className: "sg-threshold-seg",
    style: `width:${lo}%;background:var(--safe);`,
    title: `0-${lo}% Not Spam`,
  }));
  thresholdScaleBar.appendChild(el("div", {
    className: "sg-threshold-seg",
    style: `width:${mid}%;background:var(--warning);`,
    title: `${lo}-${hi}% Uncertain`,
  }));
  thresholdScaleBar.appendChild(el("div", {
    className: "sg-threshold-seg",
    style: `width:${rem}%;background:var(--danger);`,
    title: `${hi}-100% Spam`,
  }));

  if (thresholdLegend) {
    const items = [
      { label: "Not Spam", range: `0% \u2013 ${lo}%`, color: "var(--safe)" },
      { label: "Uncertain (Manual Review)", range: `${lo}% \u2013 ${hi}%`, color: "var(--warning)" },
      { label: "Spam / Smishing", range: `${hi}% \u2013 100%`, color: "var(--danger)" },
    ];
    for (const it of items) {
      thresholdLegend.appendChild(el("div", { className: "sg-threshold-pill" }, [
        el("span", { style: "display:inline-flex;align-items:center;gap:7px;" }, [
          el("span", { className: "sg-legend-swatch", style: `background:${it.color};` }),
          el("span", { textContent: it.label }),
        ]),
        el("span", { className: "mono", style: `color:${it.color};font-size:0.78rem;`, textContent: it.range }),
      ]));
    }
  }

  thresholdExplain.textContent =
    `Messages scoring between ${lo}% and ${hi}% probability are held as Uncertain (${pct(thr.uncertain_rate)} on validation) ` +
    `instead of forcing a guess; on the remaining ${pct(thr.decided_coverage)} clear predictions, test accuracy reaches ${pct(decidedAcc)}.`;
}

function renderConfusionMatrix(cm) {
  clearChildren(confusionMatrixWrap);
  const tn = cm.tn ?? 0;
  const fp = cm.fp ?? 0;
  const fn = cm.fn ?? 0;
  const tp = cm.tp ?? 0;

  confusionMatrixWrap.appendChild(el("div", { className: "sg-cm-grid" }, [
    el("div", { className: "sg-cm-axis", textContent: "" }),
    el("div", { className: "sg-cm-axis", textContent: "Pred: Safe" }),
    el("div", { className: "sg-cm-axis", textContent: "Pred: Spam" }),

    el("div", { className: "sg-cm-axis", textContent: "Actual Safe" }),
    el("div", { className: "sg-cm-cell sg-cm-tn" }, [
      el("strong", { textContent: String(tn) }),
      el("span", { textContent: "Correct Safe (TN)" }),
    ]),
    el("div", { className: "sg-cm-cell sg-cm-fp" }, [
      el("strong", { textContent: String(fp) }),
      el("span", { textContent: "False Alarm (FP)" }),
    ]),

    el("div", { className: "sg-cm-axis", textContent: "Actual Spam" }),
    el("div", { className: "sg-cm-cell sg-cm-fn" }, [
      el("strong", { textContent: String(fn) }),
      el("span", { textContent: "Missed Threat (FN)" }),
    ]),
    el("div", { className: "sg-cm-cell sg-cm-tp" }, [
      el("strong", { textContent: String(tp) }),
      el("span", { textContent: "Caught Spam (TP)" }),
    ]),
  ]));
}

function renderMetricGauges(tm, decided) {
  clearChildren(metricBarsWrap);
  const items = [
    { label: "Overall Accuracy", val: tm.accuracy, color: "var(--accent)" },
    { label: "Decided Accuracy", val: decided?.accuracy, color: "var(--accent)" },
    { label: "Spam Recall (Caught)", val: tm.spam_recall, color: "var(--safe)" },
    { label: "Spam Precision", val: tm.spam_precision, color: "var(--accent)" },
    { label: "Macro F1", val: tm.f1_macro, color: "var(--accent)" },
    { label: "ROC-AUC", val: tm.roc_auc, color: "var(--safe)" },
  ];
  for (const it of items) {
    if (typeof it.val !== "number") continue;
    const p = (it.val * 100).toFixed(2);
    metricBarsWrap.appendChild(el("div", { className: "sg-bar-chart-row", style: "grid-template-columns:150px 1fr 64px;" }, [
      el("span", { style: "font-size:0.82rem;font-weight:600;color:var(--text-secondary);", textContent: it.label }),
      el("div", { className: "sg-bar-track", style: "margin:0;height:10px;" }, [
        el("div", { style: `width:${p}%;height:100%;background:${it.color};border-radius:999px;` }),
      ]),
      el("span", { className: "mono", style: "text-align:right;font-size:0.82rem;font-weight:600;", textContent: `${p}%` }),
    ]));
  }
}

function renderHorizontalSvgChart(container, rows) {
  clearChildren(container);
  if (!rows.length) return;

  const rowH = 42;
  const labelW = 195;
  const barMaxW = 245;
  const width = 540;
  const height = rows.length * rowH + 22;

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    style: "width:100%;height:auto;display:block;",
    role: "img",
    "aria-label": "Model performance bar chart",
  });

  const minPct = 80;
  const toWidth = (val) => {
    const clamped = Math.max(minPct, Math.min(100, val * 100));
    return ((clamped - minPct) / (100 - minPct)) * barMaxW;
  };

  for (const tick of [85, 90, 95, 100]) {
    const x = labelW + ((tick - minPct) / (100 - minPct)) * barMaxW;
    svg.appendChild(svgEl("line", {
      x1: x, y1: 0, x2: x, y2: height - 18,
      stroke: "currentColor", "stroke-opacity": "0.14", "stroke-dasharray": "3 3",
    }));
    svg.appendChild(svgEl("text", {
      x, y: height - 4, "text-anchor": "middle",
      fill: "currentColor", "fill-opacity": "0.60",
      style: "font-family:var(--font-mono);font-size:10px;",
    }, `${tick}%`));
  }

  rows.forEach((r, idx) => {
    const y = idx * rowH + 6;
    const barColor = r.highlight ? "var(--accent)" : "var(--text-muted)";
    const textFill = r.highlight ? "var(--accent-ink)" : "var(--text-secondary)";

    svg.appendChild(svgEl("text", {
      x: labelW - 10, y: y + 13,
      "text-anchor": "end",
      fill: textFill,
      style: `font-family:var(--font-sans);font-size:11px;font-weight:${r.highlight ? "600" : "500"};`,
    }, r.label));

    const w1 = Math.max(4, toWidth(r.primary));
    svg.appendChild(svgEl("rect", {
      x: labelW, y: y + 1, width: w1, height: 11, rx: 4,
      fill: barColor, "fill-opacity": r.highlight ? "0.95" : "0.52",
    }));
    svg.appendChild(svgEl("text", {
      x: labelW + w1 + 7, y: y + 11,
      fill: textFill,
      style: "font-family:var(--font-mono);font-size:10px;font-weight:600;",
    }, `${(r.primary * 100).toFixed(1)}%`));

    if (typeof r.secondary === "number") {
      const w2 = Math.max(4, toWidth(r.secondary));
      svg.appendChild(svgEl("rect", {
        x: labelW, y: y + 15, width: w2, height: 8, rx: 3,
        fill: "var(--safe)", "fill-opacity": "0.82",
      }));
      svg.appendChild(svgEl("text", {
        x: labelW + w2 + 7, y: y + 22,
        fill: "var(--safe)",
        style: "font-family:var(--font-mono);font-size:9.5px;font-weight:600;",
      }, `Rec ${(r.secondary * 100).toFixed(1)}%`));
    }
  });

  container.appendChild(svg);
}

function renderDatasetBalance(dsList) {
  clearChildren(datasetBalanceChart);
  const maxRows = Math.max(...dsList.map((d) => Number(d.usable_rows || 0)), 1);

  for (const ds of dsList) {
    const ham = Number(ds.ham_count || 0);
    const spam = Number(ds.spam_count || 0);
    const tot = Math.max(ham + spam, 1);
    const scaleW = Math.max(6, (tot / maxRows) * 100);
    const hamW = (ham / tot) * 100;
    const spamW = (spam / tot) * 100;

    datasetBalanceChart.appendChild(el("div", { style: "display:grid;grid-template-columns:220px 1fr 135px;gap:12px;align-items:center;" }, [
      el("span", { style: "font-size:0.83rem;font-weight:600;color:var(--text-primary);", textContent: ds.name }),
      el("div", { style: "background:var(--surface-subtle);border:1px solid var(--border);border-radius:999px;height:14px;overflow:hidden;padding:1px;" }, [
        el("div", { style: `width:${scaleW}%;height:100%;display:flex;border-radius:999px;overflow:hidden;` }, [
          hamW > 0 ? el("div", { style: `width:${hamW}%;background:var(--safe);height:100%;`, title: `Ham: ${ham}` }) : null,
          spamW > 0 ? el("div", { style: `width:${spamW}%;background:var(--danger);height:100%;`, title: `Spam/Phishing: ${spam}` }) : null,
        ]),
      ]),
      el("span", { className: "mono", style: "font-size:0.76rem;text-align:right;color:var(--text-muted);", textContent: `${ham.toLocaleString()} / ${spam.toLocaleString()}` }),
    ]));
  }
}

async function loadModelAndData() {
  try {
    const [m, d] = await Promise.all([api.modelInfo(), api.datasetsInfo()]);

    mdVersion.textContent = m.model_version || "v3";
    const thr = m.uncertainty_thresholds || {};
    const split = m.training_split || {};
    renderThresholdScale(thr, m.test_decided_excluding_uncertain?.accuracy);

    clearChildren(modelSpecsGrid);
    modelSpecsGrid.appendChild(statTile("Model & Algorithm", m.algorithm || "\u2014", m.selected_experiment || "", "is-accent"));
    modelSpecsGrid.appendChild(statTile("Vectorization", "Word + Char TF-IDF", "1-2 word (25k) + 3-5 char_wb (30k)"));
    modelSpecsGrid.appendChild(statTile("Trained Rows (SMS)", String(split.selected_model_train_rows ?? "\u2014"), `Val: ${split.val_rows ?? 0} \u2022 Test: ${split.test_rows ?? 0}`, "is-accent"));
    modelSpecsGrid.appendChild(statTile("Calibration & Rule Weight", m.calibration || "Logistic", `Hybrid rule weight: ${m.hybrid_rule_weight ?? 0}`));
    modelSpecsGrid.appendChild(statTile("Uncertainty Band", `${Math.round((thr.low_threshold ?? 0.35) * 100)}% \u2013 ${Math.round((thr.high_threshold ?? 0.65) * 100)}%`, `Decided coverage: ${pct(thr.decided_coverage)}`));
    modelSpecsGrid.appendChild(statTile("Last Trained (UTC)", formatUtcShort(m.last_trained_utc), m.last_trained_utc || ""));

    // Untouched Test Evaluation
    const tm = m.test_evaluation_hybrid || m.test_evaluation_ml_only || {};
    clearChildren(testMetricsGrid);
    testMetricsGrid.appendChild(statTile("Accuracy", pct(tm.accuracy), `Decided-only: ${pct(m.test_decided_excluding_uncertain?.accuracy)}`, "is-accent"));
    testMetricsGrid.appendChild(statTile("Macro F1", pct(tm.f1_macro), `Spam F1: ${pct(tm.spam_f1)}`, "is-accent"));
    testMetricsGrid.appendChild(statTile("Spam Recall", pct(tm.spam_recall), `Spam Precision: ${pct(tm.spam_precision)}`, "is-accent"));
    const cm = tm.confusion_matrix || {};
    testMetricsGrid.appendChild(statTile("ROC-AUC Score", pct(tm.roc_auc), `PR-AUC: ${pct(tm.pr_auc)} \u2022 Brier: ${tm.brier_score ?? "\u2014"}`, "is-accent"));

    renderConfusionMatrix(cm);
    renderMetricGauges(tm, m.test_decided_excluding_uncertain);

    // Chart A: Validation Model Comparison
    const comp = m.model_comparison_validation || {};
    const labelMap = {
      multinomial_nb_word: "Multinomial NB (Word)",
      logreg_word: "LogReg (Word only)",
      logreg_word_char: "LogReg (Word+Char)",
      linear_svc_word_char_calibrated: "LinearSVC Calibrated",
      logreg_word_char_plus_aug2025: "LogReg + Aug2025",
      logreg_word_char_weighted_all: "LogReg Weighted All",
      linear_svc_word_char_real_only: "LinearSVC (Real only)",
      logreg_word_char_real_only: "LogReg (Real only)",
      logreg_word_char_real_plus_service_ham: "LogReg Real+Safe (Active)",
    };
    const benchRows = Object.entries(comp).map(([k, entry]) => ({
      label: labelMap[k] || k,
      primary: entry.val_metrics?.accuracy ?? 0,
      secondary: entry.val_metrics?.spam_recall ?? null,
      highlight: k === m.selected_experiment,
    }));
    renderHorizontalSvgChart(modelBenchChart, benchRows);

    // Chart B: Per-Source + NCSU + Isolated Email
    const perSrc = m.test_per_source_ml_only || {};
    const srcRows = [
      ...(perSrc.uci_sms ? [{ label: "UCI SMS Benchmark", primary: perSrc.uci_sms.accuracy, secondary: perSrc.uci_sms.spam_recall, highlight: false }] : []),
      ...(perSrc.scam_shield_sms ? [{ label: "Scam-Shield Real SMS", primary: perSrc.scam_shield_sms.accuracy, secondary: perSrc.scam_shield_sms.spam_recall, highlight: true }] : []),
      ...(perSrc.mendeley_mishra_soni ? [{ label: "Mishra & Soni SMS", primary: perSrc.mendeley_mishra_soni.accuracy, secondary: perSrc.mendeley_mishra_soni.spam_recall, highlight: false }] : []),
      ...(m.unseen_ncsu_phishing_positive_eval?.evaluated_sample
        ? [{ label: "Unseen NCSU Phishing", primary: m.unseen_ncsu_phishing_positive_eval.hybrid_flagged_or_uncertain_rate, secondary: m.unseen_ncsu_phishing_positive_eval.hybrid_recall_at_0_5, highlight: false }]
        : []),
      ...(m.email_separate_experiment?.overall_test_metrics
        ? [{ label: "Isolated Email Exp.", primary: m.email_separate_experiment.overall_test_metrics.accuracy, secondary: m.email_separate_experiment.overall_test_metrics.spam_recall, highlight: false }]
        : []),
    ];
    renderHorizontalSvgChart(perSourceChart, srcRows);

    // Per-source table
    clearChildren(perSourceTableWrap);
    perSourceTableWrap.appendChild(el("table", { className: "sg-table" }, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { textContent: "Evaluation Source" }),
          el("th", { textContent: "Rows" }),
          el("th", { textContent: "Accuracy" }),
          el("th", { textContent: "Macro F1" }),
          el("th", { textContent: "Spam Recall" }),
          el("th", { textContent: "Spam Precision" }),
          el("th", { textContent: "ROC-AUC" }),
        ]),
      ]),
      el("tbody", {}, [
        ...Object.entries(perSrc).map(([src, metrics]) =>
          el("tr", {}, [
            el("td", { className: "mono", textContent: src }),
            el("td", { className: "mono", textContent: String(metrics.n) }),
            el("td", { className: "mono", textContent: pct(metrics.accuracy) }),
            el("td", { className: "mono", textContent: pct(metrics.f1_macro) }),
            el("td", { className: "mono", textContent: pct(metrics.spam_recall) }),
            el("td", { className: "mono", textContent: pct(metrics.spam_precision) }),
            el("td", { className: "mono", textContent: String(metrics.roc_auc ?? "\u2014") }),
          ])
        ),
        m.unseen_ncsu_phishing_positive_eval?.evaluated_sample
          ? el("tr", {}, [
              el("td", { className: "mono", textContent: "ncsu_unseen_positive_only" }),
              el("td", { className: "mono", textContent: String(m.unseen_ncsu_phishing_positive_eval.evaluated_sample) }),
              el("td", { className: "mono", textContent: "\u2014 (pos only)" }),
              el("td", { className: "mono", textContent: "\u2014" }),
              el("td", { className: "mono", textContent: pct(m.unseen_ncsu_phishing_positive_eval.hybrid_recall_at_0_5) }),
              el("td", { className: "mono", textContent: "\u2014" }),
              el("td", { className: "mono", textContent: `Flagged/Uncertain: ${pct(m.unseen_ncsu_phishing_positive_eval.hybrid_flagged_or_uncertain_rate)}` }),
            ])
          : null,
        m.email_separate_experiment?.overall_test_metrics
          ? el("tr", {}, [
              el("td", { className: "mono", textContent: "email_experiment (isolated)" }),
              el("td", { className: "mono", textContent: String(m.email_separate_experiment.overall_test_metrics.n) }),
              el("td", { className: "mono", textContent: pct(m.email_separate_experiment.overall_test_metrics.accuracy) }),
              el("td", { className: "mono", textContent: pct(m.email_separate_experiment.overall_test_metrics.f1_macro) }),
              el("td", { className: "mono", textContent: pct(m.email_separate_experiment.overall_test_metrics.spam_recall) }),
              el("td", { className: "mono", textContent: pct(m.email_separate_experiment.overall_test_metrics.spam_precision) }),
              el("td", { className: "mono", textContent: String(m.email_separate_experiment.overall_test_metrics.roc_auc ?? "\u2014") }),
            ])
          : null,
      ]),
    ]));

    // Model comparison table
    clearChildren(comparisonTableWrap);
    comparisonTableWrap.appendChild(el("table", { className: "sg-table" }, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { textContent: "Experiment" }),
          el("th", { textContent: "Train Rows" }),
          el("th", { textContent: "Accuracy" }),
          el("th", { textContent: "Macro F1" }),
          el("th", { textContent: "Spam Recall" }),
          el("th", { textContent: "ROC-AUC" }),
          el("th", { textContent: "Brier" }),
        ]),
      ]),
      el("tbody", {}, Object.entries(comp).map(([ename, entry]) => {
        const vm = entry.val_metrics || {};
        const isSel = ename === m.selected_experiment;
        return el("tr", { style: isSel ? "background:var(--accent-soft);font-weight:600;" : "" }, [
          el("td", { className: "mono", textContent: isSel ? `${ename} *` : ename }),
          el("td", { className: "mono", textContent: String(entry.train_rows) }),
          el("td", { className: "mono", textContent: pct(vm.accuracy) }),
          el("td", { className: "mono", textContent: pct(vm.f1_macro) }),
          el("td", { className: "mono", textContent: pct(vm.spam_recall) }),
          el("td", { className: "mono", textContent: String(vm.roc_auc ?? "\u2014") }),
          el("td", { className: "mono", textContent: String(vm.brier_score ?? "\u2014") }),
        ]);
      })),
    ]));

    // Dataset balance chart + cards
    const dsList = d.manifest?.datasets || [];
    renderDatasetBalance(dsList);

    clearChildren(datasetsCardsGrid);
    for (const ds of dsList) {
      const ham = Number(ds.ham_count || 0);
      const spam = Number(ds.spam_count || 0);
      const tot = Math.max(ham + spam, 1);
      datasetsCardsGrid.appendChild(el("div", { className: "sg-card", style: "padding:16px;" }, [
        el("div", { className: "sg-card-header", style: "margin-bottom:8px;" }, [
          el("h3", { textContent: ds.name }),
          el("span", { className: "sg-badge sg-badge-teal mono", textContent: ds.channel || "sms" }),
        ]),
        el("p", { style: "font-size:0.84rem;", textContent: ds.role }),
        el("div", { className: "sg-ds-ratio-bar" }, [
          ham > 0 ? el("div", { style: `width:${(ham / tot) * 100}%;background:var(--safe);height:100%;` }) : null,
          spam > 0 ? el("div", { style: `width:${(spam / tot) * 100}%;background:var(--danger);height:100%;` }) : null,
        ]),
        el("div", { className: "sg-meta-row", style: "margin-top:10px;" }, [
          el("span", { textContent: `Raw: ${Number(ds.raw_rows).toLocaleString()}` }),
          el("span", { textContent: `Usable: ${Number(ds.usable_rows).toLocaleString()}` }),
          el("span", { style: "color:var(--safe);", textContent: `Ham: ${ham.toLocaleString()}` }),
          el("span", { style: "color:var(--danger);", textContent: `Spam: ${spam.toLocaleString()}` }),
          el("span", { textContent: `License: ${ds.license}` }),
        ]),
        el("p", { style: "margin-top:8px;font-size:0.80rem;color:var(--text-muted);", textContent: `Limitations: ${ds.limitations}` }),
      ]));
    }

    // Known limitations
    clearChildren(limitationsList);
    for (const lim of m.known_limitations || []) {
      limitationsList.appendChild(el("li", { className: "sg-reason-item", textContent: lim }));
    }
  } catch (err) {
    showToast(err.message || "Failed to load model & dataset metadata.", "error");
  }
}

loadModelAndData();

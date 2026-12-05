/* SpamGuard v3 API Communication Layer */
const DEFAULT_TIMEOUT_MS = 15000;

async function request(path, options = {}) {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const headers = Object.assign(
    { Accept: "application/json" },
    options.body ? { "Content-Type": "application/json" } : {},
    options.headers || {}
  );

  try {
    const res = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
    });

    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const errPayload = await res.json();
        if (errPayload && errPayload.detail) {
          detail = typeof errPayload.detail === "string"
            ? errPayload.detail
            : JSON.stringify(errPayload.detail);
        }
      } catch (_) {
        // ignore JSON parse failure on error body
      }
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }

    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      return await res.json();
    }
    return await res.text();
  } catch (err) {
    if (err.name === "AbortError") {
      throw new Error("Request timed out. Verify the SpamGuard FastAPI server is running.");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  health: () => request("/health", { timeoutMs: 5000 }),
  predict: (text, saveHistory = true) =>
    request("/predict", { method: "POST", body: { text, save_history: saveHistory } }),
  predictBatch: (messages, saveHistory = true) =>
    request("/predict/batch", {
      method: "POST",
      body: { messages, save_history: saveHistory },
      timeoutMs: 30000,
    }),
  listHistory: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.verdict && params.verdict !== "all") qs.set("verdict", params.verdict);
    if (params.date_from) qs.set("date_from", params.date_from);
    if (params.date_to) qs.set("date_to", params.date_to);
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset) qs.set("offset", String(params.offset));
    const qStr = qs.toString();
    return request(`/history${qStr ? `?${qStr}` : ""}`);
  },
  getHistoryRecord: (id) => request(`/history/${encodeURIComponent(id)}`),
  deleteHistoryRecord: (id) =>
    request(`/history/${encodeURIComponent(id)}`, { method: "DELETE" }),
  bulkDeleteHistory: (ids) =>
    request("/history/bulk-delete", { method: "POST", body: { ids } }),
  clearHistory: () => request("/history", { method: "DELETE" }),
  historyExportUrl: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.verdict && params.verdict !== "all") qs.set("verdict", params.verdict);
    if (params.date_from) qs.set("date_from", params.date_from);
    if (params.date_to) qs.set("date_to", params.date_to);
    const qStr = qs.toString();
    return `/history/export${qStr ? `?${qStr}` : ""}`;
  },
  analyticsSummary: () => request("/analytics/summary"),
  modelInfo: () => request("/model/info"),
  datasetsInfo: () => request("/datasets/info"),
  inspectLink: (url) => request("/links/inspect", { method: "POST", body: { url } }),
};

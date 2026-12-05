import { api } from "../api.js";
import { initShell } from "../ui.js";

initShell("/");

const homeEngineBadge = document.getElementById("homeEngineBadge");
const homeModelMeta = document.getElementById("homeModelMeta");

api.health()
  .then((h) => {
    if (homeEngineBadge) {
      homeEngineBadge.textContent = h.status === "ok" ? "Engine Ready" : "Degraded";
    }
    if (homeModelMeta) {
      homeModelMeta.textContent = `Model: ${h.model_version || "spamguard-sms-v3.0.0"}`;
    }
  })
  .catch(() => {
    if (homeEngineBadge) homeEngineBadge.textContent = "Offline";
    if (homeModelMeta) homeModelMeta.textContent = "Model: unavailable";
  });

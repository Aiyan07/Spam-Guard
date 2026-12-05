import { api } from "../api.js";
import { initShell } from "../ui.js";

initShell("/about");

const aboutModelVer = document.getElementById("aboutModelVer");
const aboutTestAcc = document.getElementById("aboutTestAcc");
const aboutTestSub = document.getElementById("aboutTestSub");
const aboutSpamRec = document.getElementById("aboutSpamRec");

api.modelInfo()
  .then((m) => {
    if (aboutModelVer) aboutModelVer.textContent = m.model_version || "spamguard-sms-v3.0.0";
    const tm = m.test_evaluation_hybrid || m.test_evaluation_ml_only || {};
    if (aboutTestAcc && typeof tm.accuracy === "number") {
      aboutTestAcc.textContent = `${(tm.accuracy * 100).toFixed(2)}%`;
    }
    if (aboutTestSub && typeof tm.n === "number") {
      aboutTestSub.textContent = `Untouched real SMS (n=${tm.n.toLocaleString()})`;
    }
    if (aboutSpamRec && typeof tm.spam_recall === "number") {
      aboutSpamRec.textContent = `${(tm.spam_recall * 100).toFixed(2)}%`;
    }
  })
  .catch(() => {
    if (aboutModelVer) aboutModelVer.textContent = "Offline";
  });

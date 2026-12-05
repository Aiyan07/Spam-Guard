/* SpamGuard v3 Shared UI Shell, XSS-Safe Helpers, Modals, Toasts, & Theme */
import { api } from "./api.js";

const THEME_KEY = "spamguard_theme_pref";

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined) continue;
    if (k === "className") {
      node.className = v;
    } else if (k === "textContent") {
      node.textContent = String(v);
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  const childList = Array.isArray(children) ? children : [children];
  for (const c of childList) {
    if (c === null || c === undefined) continue;
    if (typeof c === "string" || typeof c === "number") {
      node.appendChild(document.createTextNode(String(c)));
    } else {
      node.appendChild(c);
    }
  }
  return node;
}

export function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function verdictBadge(verdict) {
  const v = (verdict || "").toLowerCase();
  if (v === "spam") return el("span", { className: "sg-badge sg-badge-spam", textContent: "Spam" });
  if (v === "ham") return el("span", { className: "sg-badge sg-badge-ham", textContent: "Not Spam" });
  return el("span", { className: "sg-badge sg-badge-uncertain", textContent: "Uncertain" });
}

export function formatUtcShort(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr;
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function csvEscapeCell(val) {
  let s = String(val ?? "");
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

export function showToast(message, type = "info") {
  let stack = document.getElementById("sgToastStack");
  if (!stack) {
    stack = el("div", { id: "sgToastStack", className: "sg-toast-stack", "aria-live": "polite" });
    document.body.appendChild(stack);
  }
  const toast = el("div", {
    className: `sg-toast ${type === "error" ? "is-error" : type === "success" ? "is-success" : ""}`,
    textContent: message,
  });
  stack.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 3600);
}

export function confirmAction({ title, message, confirmLabel = "Confirm", danger = true }) {
  return new Promise((resolve) => {
    let backdrop = document.getElementById("sgConfirmModal");
    if (!backdrop) {
      backdrop = el("div", {
        id: "sgConfirmModal",
        className: "sg-modal-backdrop",
        role: "dialog",
        "aria-modal": "true",
      });
      document.body.appendChild(backdrop);
    }
    clearChildren(backdrop);

    const close = (val) => {
      backdrop.classList.remove("is-open");
      resolve(val);
    };

    const modal = el("div", { className: "sg-modal" }, [
      el("h3", { textContent: title }),
      el("p", { style: "margin-top:8px;", textContent: message }),
      el("div", { className: "sg-actions", style: "margin-top:18px;justify-content:flex-end;" }, [
        el("button", {
          type: "button",
          className: "sg-btn sg-btn-secondary",
          textContent: "Cancel",
          onClick: () => close(false),
        }),
        el("button", {
          type: "button",
          className: `sg-btn ${danger ? "sg-btn-danger" : "sg-btn-primary"}`,
          textContent: confirmLabel,
          onClick: () => close(true),
        }),
      ]),
    ]);

    backdrop.appendChild(modal);
    backdrop.classList.add("is-open");
  });
}

export function openInfoModal(title, contentNode) {
  let backdrop = document.getElementById("sgInfoModal");
  if (!backdrop) {
    backdrop = el("div", {
      id: "sgInfoModal",
      className: "sg-modal-backdrop",
      role: "dialog",
      "aria-modal": "true",
    });
    document.body.appendChild(backdrop);
  }
  clearChildren(backdrop);
  const close = () => backdrop.classList.remove("is-open");

  const modal = el("div", { className: "sg-modal" }, [
    el("div", { className: "sg-card-header" }, [
      el("h3", { textContent: title }),
      el("button", {
        type: "button",
        className: "sg-btn sg-btn-ghost sg-btn-sm",
        textContent: "Close",
        onClick: close,
      }),
    ]),
    contentNode,
  ]);
  backdrop.appendChild(modal);
  backdrop.onclick = (e) => {
    if (e.target === backdrop) close();
  };
  backdrop.classList.add("is-open");
}

function applyTheme(theme) {
  if (theme === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
  const btn = document.getElementById("sgThemeToggle");
  if (btn) {
    btn.textContent = theme === "dark" ? "Light theme" : "Dark theme";
  }
}

export function initShell(activeRoute) {
  const savedTheme = localStorage.getItem(THEME_KEY) || "light";
  applyTheme(savedTheme);

  document.querySelectorAll(".sg-nav-link").forEach((link) => {
    if (link.getAttribute("href") === activeRoute) {
      link.classList.add("is-active");
      link.setAttribute("aria-current", "page");
    }
  });

  const themeBtn = document.getElementById("sgThemeToggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      localStorage.setItem(THEME_KEY, next);
      applyTheme(next);
    });
  }

  const sidebar = document.getElementById("sgSidebar");
  const backdrop = document.getElementById("sgBackdrop");
  const menuBtn = document.getElementById("sgMobileMenuBtn");

  const closeMenu = () => {
    sidebar?.classList.remove("is-open");
    backdrop?.classList.remove("is-open");
    menuBtn?.setAttribute("aria-expanded", "false");
  };

  if (menuBtn && sidebar && backdrop) {
    menuBtn.addEventListener("click", () => {
      const open = sidebar.classList.toggle("is-open");
      backdrop.classList.toggle("is-open", open);
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    backdrop.addEventListener("click", closeMenu);
    sidebar.querySelectorAll("a").forEach((a) => a.addEventListener("click", closeMenu));
  }

  // Live backend health indicator
  const statusText = document.getElementById("sgApiStatusText");
  const statusDot = document.getElementById("sgApiStatusDot");
  if (statusText && statusDot) {
    api.health()
      .then((h) => {
        if (h.status === "ok" && h.model_loaded && h.database_ok) {
          statusDot.className = "sg-status-dot is-ok";
          statusText.textContent = h.model_version || "API Ready";
        } else {
          statusDot.className = "sg-status-dot is-err";
          statusText.textContent = "Degraded";
        }
      })
      .catch(() => {
        statusDot.className = "sg-status-dot is-err";
        statusText.textContent = "API Offline";
      });
  }
}

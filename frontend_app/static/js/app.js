"use strict";

const methodSelect = document.querySelector("#attack-method");
const settings = document.querySelectorAll(".setting-group");
function updateSettings() {
  if (!methodSelect) return;
  for (const group of settings) {
    const active = group.dataset.method === methodSelect.value;
    group.hidden = !active;
    for (const field of group.querySelectorAll("input, select")) field.disabled = !active;
  }
}
if (methodSelect) {
  methodSelect.addEventListener("change", updateSettings);
  updateSettings();
}

const resultPanel = document.querySelector("[data-status-url]");
if (resultPanel) {
  const statusUrl = resultPanel.dataset.statusUrl;
  const poll = async () => {
    try {
      const response = await fetch(statusUrl, { headers: { Accept: "application/json" } });
      if (!response.ok) return;
      const job = await response.json();
      if (job.status === "complete") window.location.reload();
      else window.setTimeout(poll, 1200);
    } catch (_error) {
      window.setTimeout(poll, 2500);
    }
  };
  if (document.querySelector(".status-running")) window.setTimeout(poll, 1200);
}

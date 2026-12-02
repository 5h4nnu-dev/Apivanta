import { loadSettings, saveSettings, type Settings } from "../core/settings";
import { db } from "../core/db";

chrome.runtime.onInstalled.addListener(async (details) => {
  const s = await loadSettings();
  await saveSettings(s);
  chrome.alarms.create("retention", { periodInMinutes: 60 });

  if (details.reason === "install") {
    chrome.runtime.openOptionsPage();
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === "retention") {
    const s = await loadSettings();
    await db.enforceRetention(s.retentionDays);
  }
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes["apivanta.settings"]) {
    // Settings changes are read on demand by the devtools panel.
  }
});

export type { Settings };
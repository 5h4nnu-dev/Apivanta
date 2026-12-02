import { loadSettings, saveSettings, type Settings } from "../core/settings";
import { db } from "../core/db";

chrome.runtime.onInstalled.addListener(async (details) => {
  try {
    const s = await loadSettings();
    // Re-saving migrates legacy-encrypted keys to the current salt scheme.
    await saveSettings(s);
  } catch (err) {
    console.error("[Apivanta] Failed to initialize settings:", err);
  }

  chrome.alarms.create("retention", { periodInMinutes: 60 });

  if (details.reason === "install") {
    chrome.runtime.openOptionsPage();
  }
});

chrome.runtime.onStartup.addListener(async () => {
  try {
    const existing = await chrome.alarms.get("retention");
    if (!existing) chrome.alarms.create("retention", { periodInMinutes: 60 });
  } catch (err) {
    console.error("[Apivanta] Failed to ensure retention alarm:", err);
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "retention") return;
  try {
    const s = await loadSettings();
    await db.enforceRetention(s.retentionDays);
  } catch (err) {
    console.error("[Apivanta] Retention run failed:", err);
  }
});

export type { Settings };

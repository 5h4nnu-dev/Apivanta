import { loadSettings, saveSettings } from "../core/settings";

const apiKeyInput = document.getElementById("apiKey") as HTMLInputElement;
const consentCheckbox = document.getElementById("consent") as HTMLInputElement;
const saveBtn = document.getElementById("saveBtn") as HTMLButtonElement;
const status = document.getElementById("status") as HTMLDivElement;

function updateSaveBtn() {
  saveBtn.disabled = !apiKeyInput.value.trim() || !consentCheckbox.checked;
}

apiKeyInput.addEventListener("input", updateSaveBtn);
consentCheckbox.addEventListener("change", updateSaveBtn);

// Prefill from existing settings so saving does not wipe other preferences.
loadSettings()
  .then((current) => {
    if (current.groqApiKey) apiKeyInput.value = current.groqApiKey;
    consentCheckbox.checked = current.aiConsent;
    updateSaveBtn();
  })
  .catch(() => {
    // Start with a blank form if storage cannot be read.
  });

saveBtn.addEventListener("click", async () => {
  saveBtn.disabled = true;
  saveBtn.textContent = "Saving...";
  status.textContent = "";
  status.className = "status";

  try {
    const current = await loadSettings();
    await saveSettings({
      ...current,
      aiConsent: true,
      groqApiKey: apiKeyInput.value.trim(),
    });
    status.textContent = "Saved! You can close this tab.";
    status.className = "status success";
    apiKeyInput.disabled = true;
    consentCheckbox.disabled = true;
    saveBtn.style.display = "none";
  } catch (err) {
    status.textContent = "Failed to save: " + (err as Error).message;
    status.className = "status error";
    saveBtn.disabled = false;
    saveBtn.textContent = "Save & Continue";
  }
});

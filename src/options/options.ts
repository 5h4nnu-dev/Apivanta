import { encrypt } from "../core/settings";

const apiKeyInput = document.getElementById('apiKey') as HTMLInputElement;
const consentCheckbox = document.getElementById('consent') as HTMLInputElement;
const saveBtn = document.getElementById('saveBtn') as HTMLButtonElement;
const status = document.getElementById('status') as HTMLDivElement;

function updateSaveBtn() {
  saveBtn.disabled = !apiKeyInput.value.trim() || !consentCheckbox.checked;
}

apiKeyInput.addEventListener('input', updateSaveBtn);
consentCheckbox.addEventListener('change', updateSaveBtn);

saveBtn.addEventListener('click', async () => {
  saveBtn.disabled = true;
  saveBtn.textContent = 'Saving...';
  status.textContent = '';
  status.className = 'status';

  try {
    const enc = await encrypt(apiKeyInput.value.trim());
    await chrome.storage.local.set({
      'apivanta.settings': { aiConsent: true, retentionDays: 7 },
      'apivanta.settings.enc': enc,
    });
    status.textContent = 'Saved! You can close this tab.';
    status.className = 'status success';
    apiKeyInput.disabled = true;
    consentCheckbox.disabled = true;
    saveBtn.style.display = 'none';
  } catch (err) {
    status.textContent = 'Failed to save: ' + (err as Error).message;
    status.className = 'status error';
    saveBtn.disabled = false;
    saveBtn.textContent = 'Save & Continue';
  }
});
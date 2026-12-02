export interface Settings {
  monitoring: boolean;
  aiConsent: boolean;
  groqApiKey: string;
  retentionDays: number;
}

const KEY = "apivanta.settings";
const ENCRYPTED_KEY_SUFFIX = ".enc";

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

async function getEncryptionKey(): Promise<CryptoKey> {
  const salt = ENCODER.encode("apivanta-salt-v1");
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    ENCODER.encode(chrome.runtime.id),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encrypt(plaintext: string): Promise<string> {
  if (!plaintext) return "";
  const key = await getEncryptionKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    ENCODER.encode(plaintext),
  );
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return btoa(String.fromCharCode(...combined));
}

async function decrypt(ciphertextB64: string): Promise<string> {
  if (!ciphertextB64) return "";
  try {
    const key = await getEncryptionKey();
    const combined = Uint8Array.from(atob(ciphertextB64), (c) => c.charCodeAt(0));
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ciphertext,
    );
    return DECODER.decode(plaintext);
  } catch {
    return "";
  }
}

export const DEFAULT_SETTINGS: Settings = {
  monitoring: false,
  aiConsent: false,
  groqApiKey: "",
  retentionDays: 7,
};

export async function loadSettings(): Promise<Settings> {
  const got = await chrome.storage.local.get([KEY, KEY + ENCRYPTED_KEY_SUFFIX]);
  const base = { ...DEFAULT_SETTINGS, ...(got[KEY] as Partial<Settings> | undefined) };
  const enc = got[KEY + ENCRYPTED_KEY_SUFFIX] as string | undefined;
  if (enc) {
    base.groqApiKey = await decrypt(enc);
  }
  return base;
}

export async function saveSettings(s: Settings): Promise<void> {
  const { groqApiKey, ...rest } = s;
  const enc = groqApiKey ? await encrypt(groqApiKey) : "";
  await chrome.storage.local.set({
    [KEY]: rest,
    [KEY + ENCRYPTED_KEY_SUFFIX]: enc,
  });
}
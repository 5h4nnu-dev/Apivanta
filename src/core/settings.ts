export interface Settings {
  monitoring: boolean;
  aiConsent: boolean;
  groqApiKey: string;
  retentionDays: number;
}

const KEY = "apivanta.settings";
const ENCRYPTED_KEY_SUFFIX = ".enc";
const SALT_KEY = "apivanta.crypto.salt";

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

const ITERATIONS = 210_000;
// Older releases derived the key with a fixed salt at 100k iterations.
const LEGACY_SALT = ENCODER.encode("apivanta-salt-v1");
const LEGACY_ITERATIONS = 100_000;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

async function deriveKey(salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    ENCODER.encode(chrome.runtime.id),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function getStoredSalt(): Promise<Uint8Array<ArrayBuffer> | null> {
  const got = await chrome.storage.local.get(SALT_KEY);
  const stored = got[SALT_KEY] as string | undefined;
  return stored ? base64ToBytes(stored) : null;
}

async function getOrCreateSalt(): Promise<Uint8Array<ArrayBuffer>> {
  const existing = await getStoredSalt();
  if (existing) return existing;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  await chrome.storage.local.set({ [SALT_KEY]: bytesToBase64(salt) });
  return salt;
}

export async function encrypt(plaintext: string): Promise<string> {
  if (!plaintext) return "";
  const key = await deriveKey(await getOrCreateSalt(), ITERATIONS);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    ENCODER.encode(plaintext),
  );
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return bytesToBase64(combined);
}

async function decrypt(ciphertextB64: string): Promise<string> {
  if (!ciphertextB64) return "";
  let combined: Uint8Array;
  try {
    combined = base64ToBytes(ciphertextB64);
  } catch {
    return "";
  }
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);

  const attempts: { salt: Uint8Array<ArrayBuffer>; iterations: number }[] = [];
  const storedSalt = await getStoredSalt();
  if (storedSalt) attempts.push({ salt: storedSalt, iterations: ITERATIONS });
  attempts.push({ salt: LEGACY_SALT, iterations: LEGACY_ITERATIONS });

  for (const { salt, iterations } of attempts) {
    try {
      const key = await deriveKey(salt, iterations);
      const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
      return DECODER.decode(plaintext);
    } catch {
      // Try the next derivation strategy.
    }
  }
  return "";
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

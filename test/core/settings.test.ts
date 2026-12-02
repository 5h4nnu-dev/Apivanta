import { beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS, loadSettings, saveSettings } from "@/core/settings";

const memory = new Map<string, unknown>();
const CHROME_ID = "test-extension-id";

function installChromeMock() {
  vi.stubGlobal("chrome", {
    runtime: { id: CHROME_ID },
    storage: {
      local: {
        get: async (keys: string | string[]) => {
          const list = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const key of list) if (memory.has(key)) out[key] = memory.get(key);
          return out;
        },
        set: async (items: Record<string, unknown>) => {
          for (const [key, value] of Object.entries(items)) memory.set(key, value);
        },
      },
    },
  });
}

/** Encrypt with the pre-upgrade scheme (fixed salt, 100k iterations). */
async function legacyEncrypt(plaintext: string): Promise<string> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(CHROME_ID),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  const key = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: encoder.encode("apivanta-salt-v1"),
      iterations: 100_000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return btoa(String.fromCharCode(...combined));
}

beforeEach(() => {
  memory.clear();
  installChromeMock();
});

describe("settings", () => {
  it("returns defaults when nothing is stored", async () => {
    expect(await loadSettings()).toEqual(DEFAULT_SETTINGS);
  });

  it("round-trips an API key and stores a random salt", async () => {
    await saveSettings({ ...DEFAULT_SETTINGS, aiConsent: true, groqApiKey: "gsk_secret" });

    const loaded = await loadSettings();
    expect(loaded.groqApiKey).toBe("gsk_secret");
    expect(loaded.aiConsent).toBe(true);

    const salt = memory.get("apivanta.crypto.salt");
    expect(typeof salt).toBe("string");
    expect(salt).not.toContain("gsk_secret");

    const plain = memory.get("apivanta.settings") as Record<string, unknown>;
    expect(plain.groqApiKey).toBeUndefined();
  });

  it("decrypts keys written by the legacy fixed-salt scheme", async () => {
    memory.set("apivanta.settings", { monitoring: true, aiConsent: true, retentionDays: 14 });
    memory.set("apivanta.settings.enc", await legacyEncrypt("legacy-key"));

    const loaded = await loadSettings();
    expect(loaded.groqApiKey).toBe("legacy-key");
    expect(loaded.monitoring).toBe(true);
    expect(loaded.retentionDays).toBe(14);
  });

  it("re-encrypts a legacy key with the new scheme when saved again", async () => {
    memory.set("apivanta.settings", { monitoring: false, aiConsent: true, retentionDays: 7 });
    memory.set("apivanta.settings.enc", await legacyEncrypt("legacy-key"));

    await saveSettings(await loadSettings());

    expect(memory.has("apivanta.crypto.salt")).toBe(true);
    expect(await loadSettings()).toMatchObject({ groqApiKey: "legacy-key" });
  });
});

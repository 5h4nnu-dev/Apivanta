// @ts-check
import { defineManifest } from "@crxjs/vite-plugin";

export default defineManifest({
  manifest_version: 3,
  name: "Apivanta",
  version: "0.1.0",
  description: "AI-powered passive API security analyst and learning companion.",
  permissions: ["storage", "devtools", "alarms"],
  host_permissions: ["<all_urls>"],
  background: {
    service_worker: "src/background/index.ts",
    type: "module",
  },
  devtools_page: "src/devtools/index.html",
  action: {
    default_popup: "src/popup/index.html",
    default_title: "Apivanta",
  },
  options_page: "src/options/index.html",
  icons: {
    16: "icons/icon16.png",
    48: "icons/icon48.png",
    128: "icons/icon128.png",
  },
});
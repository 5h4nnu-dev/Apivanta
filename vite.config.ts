import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { crx } from "@crxjs/vite-plugin";
import manifest from "./src/manifest.config";

export default defineConfig({
  plugins: [react(), crx({ manifest })],
  build: {
    rollupOptions: {
      input: {
        devtools: "src/devtools/index.html",
        panel: "src/panel/index.html",
        popup: "src/popup/index.html",
        options: "src/options/index.html",
      },
    },
  },
  server: {
    port: 5199,
    strictPort: true,
    hmr: {
      port: 5199,
    },
  },
});
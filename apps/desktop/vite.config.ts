/************************************************************************************************
 * @file   vite.config.ts
 *
 * @brief  Vite and SvelteKit config, static build on a fixed dev port for Tauri
 *
 * @date   2026-12-22
 * @author Aryan Kashem
 ************************************************************************************************/

import adapter from "@sveltejs/adapter-static";
import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

export default defineConfig({
  // Tauri has no server, so the whole app is one static page
  plugins: [
    sveltekit({ adapter: adapter({ fallback: "index.html" }) }),
  ],
  // Keep Rust errors visible in the terminal
  clearScreen: false,
  server: {
    // tauri.conf.json devUrl points here
    port: 1420,
    strictPort: true,
    host: "localhost",
    watch: { ignored: ["**/src-tauri/**"] },
  },
});

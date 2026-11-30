import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig(({ mode }) => {
  const backend = loadEnv(mode, ".", "STACKPARITY_").STACKPARITY_DASHBOARD_URL || "http://127.0.0.1:8501";
  return {
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "../src/stackparity/web_dist",
    emptyOutDir: true,
  },
  server: {
    proxy: {
      "/api": backend,
      "/ws": {
        target: backend,
        ws: true,
      },
    },
  },
  };
});

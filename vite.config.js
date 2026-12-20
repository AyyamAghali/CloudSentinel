import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
const scanner = readFileSync("engine/scanner.py");
export default defineConfig({
  plugins: [
    react(),
    {
      name: "scanner",
      configureServer(server) {
        server.middlewares.use("/scanner.py", (_req, res) => {
          res.setHeader("Content-Type", "text/plain");
          res.end(scanner);
        });
      },
    },
  ],
  define: {
    __SCANNER_SHA__: JSON.stringify(
      createHash("sha256").update(scanner).digest("hex"),
    ),
  },
});

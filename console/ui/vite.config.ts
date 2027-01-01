import { readFileSync } from "node:fs";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// Keep the notices with the assets in the wheel, Docker image and offline demo.
function thirdPartyNotices(): Plugin {
  const fileName = "assets/third-party-notices.txt";
  return {
    name: "sorofence-notices",
    transformIndexHtml() {
      return [{ tag: "link", attrs: { rel: "license", href: "/" + fileName } }];
    },
    apply: "build",
    generateBundle() {
      const read = (file: string) =>
        readFileSync(new URL(file, import.meta.url), "utf8")
          .replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").trim();
      const manifest = JSON.parse(read("package.json"));
      const packages = new Set([...Object.keys(manifest.dependencies), "scheduler"]);
      const sections = ["SoroFence console — third-party notices"];
      for (const name of [...packages].sort()) {
        const dir = `node_modules/${name}/`;
        const { version, license } = JSON.parse(read(dir + "package.json"));
        const heading = `## ${name} ${version} (${license})`;
        if (name === "@stellar/varial-sdk") {
          // Varial ships a NOTICE including its embedded dependencies.
          // The pinned TypeScript package carries the Apache 2.0 text.
          const apache = read("node_modules/typescript/LICENSE.txt");
          if (license !== "Apache-2.0" || !apache.startsWith("Apache License") ||
              !apache.includes("Version 2.0, January 2004") ||
              !apache.endsWith("END OF TERMS AND CONDITIONS")) {
            this.error("Review the Varial license before shipping the console.");
          }
          sections.push(heading, read(dir + "NOTICE.md"), apache);
        } else {
          const text = read(dir + "LICENSE");
          if (!license || !text) this.error(`Missing license for ${name}`);
          sections.push(heading, text);
        }
      }
      this.emitFile({
        type: "asset",
        fileName,
        source: sections.join("\n\n") + "\n",
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), thirdPartyNotices()],
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    target: "es2020",
  },
  server: {
    fs: { allow: [".", "../../packages/sorofence-sdk/dist"] },
    proxy: {
      "/api": "http://127.0.0.1:8787",
      "/x402": "http://127.0.0.1:8787",
    },
  },
});

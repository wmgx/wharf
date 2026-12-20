import fs from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// 本地开发：WHARF_URL=http://<控制面>:7700 npm run dev
const target = process.env.WHARF_URL ?? "http://127.0.0.1:7700";

function reviewAnnotatorPlugin(): Plugin {
  const reviewDir = path.resolve(__dirname, "../doc/local/ui-review");
  const jsonFile = path.join(reviewDir, "annotations.json");
  const mdFile = path.join(reviewDir, "annotations.md");
  const safeName = /^[a-zA-Z0-9._-]+\.png$/;

  return {
    name: "wharf-review-annotator",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/__review", (req, res, next) => {
        const url = (req.url ?? "").split("?")[0];

        if (req.method === "GET" && url === "/load") {
          try {
            const raw = fs.existsSync(jsonFile) ? fs.readFileSync(jsonFile, "utf8") : '{"comments":[]}';
            res.statusCode = 200;
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.end(raw);
          } catch (err) {
            res.statusCode = 500;
            res.end(JSON.stringify({ error: String(err) }));
          }
          return;
        }

        if (req.method === "GET" && url.startsWith("/shots/")) {
          const name = decodeURIComponent(url.slice("/shots/".length));
          if (!safeName.test(name)) {
            res.statusCode = 400;
            res.end("bad filename");
            return;
          }
          const filePath = path.join(reviewDir, name);
          if (!fs.existsSync(filePath)) {
            res.statusCode = 404;
            res.end("not found");
            return;
          }
          res.statusCode = 200;
          res.setHeader("Content-Type", "image/png");
          res.setHeader("Cache-Control", "no-store");
          fs.createReadStream(filePath).pipe(res);
          return;
        }

        if (req.method === "POST" && url === "/save") {
          const chunks: Buffer[] = [];
          req.on("data", (chunk: Buffer) => chunks.push(chunk));
          req.on("end", () => {
            try {
              const payload = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as {
                comments?: Array<{ screenshotFile?: string }>;
                markdown?: string;
                screenshots?: Record<string, string>;
              };
              const comments = Array.isArray(payload.comments) ? payload.comments : [];
              fs.mkdirSync(reviewDir, { recursive: true });

              if (payload.screenshots && typeof payload.screenshots === "object") {
                for (const [name, dataUrl] of Object.entries(payload.screenshots)) {
                  if (!safeName.test(name) || typeof dataUrl !== "string") continue;
                  const b64 = dataUrl.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, "");
                  fs.writeFileSync(path.join(reviewDir, name), Buffer.from(b64, "base64"));
                }
              }

              const activeShots = new Set(
                comments.map((c) => c.screenshotFile).filter((x): x is string => typeof x === "string" && safeName.test(x))
              );
              for (const entry of fs.readdirSync(reviewDir)) {
                if (safeName.test(entry) && !activeShots.has(entry)) {
                  fs.unlinkSync(path.join(reviewDir, entry));
                }
              }

              fs.writeFileSync(jsonFile, JSON.stringify({ updatedAt: new Date().toISOString(), comments }, null, 2));
              if (typeof payload.markdown === "string") {
                fs.writeFileSync(mdFile, payload.markdown, "utf8");
              }

              res.statusCode = 200;
              res.setHeader("Content-Type", "application/json; charset=utf-8");
              res.end(JSON.stringify({ ok: true, count: comments.length }));
            } catch (err) {
              res.statusCode = 500;
              res.end(JSON.stringify({ error: String(err) }));
            }
          });
          return;
        }

        next();
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), reviewAnnotatorPlugin()],
  resolve: {
    alias: { "@": path.resolve(__dirname, "src") },
    // 弹窗和下拉菜单共享同一份浮层栈，Esc 只关闭最上层。
    dedupe: ["@radix-ui/react-dismissable-layer"],
  },
  optimizeDeps: {
    include: ["@xyflow/react"],
  },
  // 控制面校验 Origin 和 Host 同源，代理改写 Host 时 Origin 也要跟着改。
  server: { proxy: { "/api": { target, changeOrigin: true, headers: { origin: new URL(target).origin } } } },
  // 首屏 gzip 后约 200 KB（React 19 + Radix），对内网管理面板可以接受。
  build: { outDir: "dist", emptyOutDir: true, chunkSizeWarningLimit: 800 },
});

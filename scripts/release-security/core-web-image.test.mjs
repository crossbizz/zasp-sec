import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);

test("the web image's copied build context resolves the Vite config and compliance catalog", async t => {
  const directory = await mkdtemp(path.join(tmpdir(), "zasp-web-image-config-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const dockerfile = await readFile(new URL("../../deploy/production/web.Dockerfile", import.meta.url), "utf8");
  const buildInputs = dockerfile.split("RUN npm run build")[0];
  for (const [, instruction] of buildInputs.matchAll(/^COPY (.+)$/gm)) {
    const args = instruction.split(/\s+/);
    const destination = args.pop();
    for (const source of args) {
      const target = path.join(directory, destination, destination.endsWith("/") ? path.basename(source) : "");
      await mkdir(path.dirname(target), { recursive: true });
      await cp(new URL("../../" + source, import.meta.url), target, { recursive: true });
    }
  }
  await symlink(new URL("../../node_modules", import.meta.url), path.join(directory, "node_modules"), "dir");
  const checkBuild = `import { build, loadConfigFromFile } from "vite";
    const config = await loadConfigFromFile({ command: "build", mode: "production" }, "./vite.config.ts");
    if (!config?.config.plugins?.length) throw new Error("Missing production Vite configuration");
    await build({ configFile: false, build: { write: false,
      lib: { entry: "app/features/sessions/FrameworkSurfaceReview.tsx", formats: ["es"] },
      rollupOptions: { external: ["react", "react/jsx-runtime"] },
    } });`;
  await exec(process.execPath, ["--input-type=module", "-e", checkBuild], { cwd: directory, timeout: 120_000 });
});

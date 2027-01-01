/** Run a Python command from npm without requiring a POSIX shell on Windows. */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const windows = process.platform === "win32";
const relative = windows ? "Scripts/python.exe" : "bin/python";
const local = join(root, ".venv-demo", relative);
const candidates = [];
if (process.env.VIRTUAL_ENV) {
  candidates.push([join(process.env.VIRTUAL_ENV, relative)]);
} else if (existsSync(local)) {
  candidates.push([local]);
}
candidates.push(...(windows ? [["python"], ["py", "-3"], ["python3"]] : [["python3"], ["python"]]));

const args = process.argv.slice(2);
for (const [executable, ...prefix] of candidates) {
  const result = spawnSync(executable, [...prefix, ...args], { cwd: root, stdio: "inherit" });
  if (result.error?.code === "ENOENT") continue;
  if (result.error) {
    console.error(result.error.message);
    process.exit(1);
  }
  // Only try another interpreter when the process could not be started.
  process.exit(result.status ?? (result.signal === "SIGINT" ? 130 : 1));
}
console.error("Python 3.10+ is required. Install Python or activate a virtual environment.");
process.exit(127);

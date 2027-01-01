import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

const ui = new URL("../", import.meta.url);
const text = (path) => readFileSync(new URL(path, ui), "utf8").replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").trim();
const lock = JSON.parse(text("package-lock.json")).packages;
const dependencies = Object.keys(lock[""].dependencies);

test("the offline demo carries the installed notices and locked versions", () => {
  const notices = text("dist/assets/third-party-notices.txt").split(/^## /m).slice(1);
  const packages = [...dependencies, "scheduler"];
  assert.equal(notices.length, packages.length);
  for (const name of packages) {
    const dir = "node_modules/" + name;
    const { version, license } = lock[dir];
    const heading = name + " " + version + " (" + license + ")\n";
    const section = notices.find((part) => part.startsWith(heading));
    assert.ok(section, heading);
    const files = name === "@stellar/varial-sdk"
      ? [dir + "/NOTICE.md", "node_modules/typescript/LICENSE.txt"]
      : [dir + "/LICENSE"];
    for (const file of files) {
      const content = text(file);
      assert.ok(content.length > 0 && section.includes(content), file);
    }
  }
});

// Vite can inline small WOFF2 files. Compare the bytes for each family and
// Unicode range so a subset swap also fails when the filenames still exist.
function faces(css, resolve) {
  const records = [];
  for (const [, rule] of css.matchAll(/@font-face\s*\{([^}]+)\}/g)) {
    const family = rule.match(/font-family:\s*([^;]+)/)[1].replace(/['"]/g, "");
    const range = rule.match(/unicode-range:\s*([^;]+)/)[1].replace(/\s/g, "");
    const url = rule.match(/url\(["']?([^"')]+)["']?\)/)[1];
    const digest = createHash("sha256").update(resolve(url)).digest("hex");
    records.push([family, range, digest]);
  }
  assert.ok(records.length > 0);
  return records;
}

test("each shipped font face matches the installed Fontsource subset", () => {
  const expected = dependencies.filter((name) => name.startsWith("@fontsource-variable/")).flatMap((name) => {
    const dir = "node_modules/" + name + "/";
    return faces(text(dir + "index.css"), (url) => readFileSync(new URL(dir + url, ui)));
  });
  const [, css] = text("dist/index.html").match(/href="(\/assets\/[^"]+\.css)"/);
  const actual = faces(text("dist" + css), (url) => {
    const prefix = "data:font/woff2;base64,";
    if (url.startsWith(prefix)) return Buffer.from(url.slice(prefix.length), "base64");
    assert.match(url, /^\/assets\/[\w-]+\.woff2$/);
    return readFileSync(new URL("dist" + url, ui));
  });
  assert.deepEqual(actual.sort(), expected.sort());
});

"use strict";
// Build step: load hook.cjs before the OpenCTI backend entry point.
const fs = require("node:fs");
const path = require("node:path");

const buildDir = process.argv[2] || "/opt/opencti/build";
const hook = path.join(__dirname, "hook.cjs");
const { pathToFileURL } = require("node:url");
const entry = ["back.mjs", "back.js", "back.cjs"].map((f) => path.join(buildDir, f)).find((f) => fs.existsSync(f));
if (!entry) {
  console.error(`[osint] OpenCTI entry point not found in ${buildDir}`);
  process.exit(1);
}
const source = fs.readFileSync(entry, "utf8");
const spec = entry.endsWith(".mjs") ? pathToFileURL(hook).href : hook;
if (!source.includes(JSON.stringify(spec))) {
  const line = entry.endsWith(".mjs") ? `import ${JSON.stringify(spec)};\n` : `require(${JSON.stringify(spec)});\n`;
  const cut = source.startsWith("#!") ? source.indexOf("\n") + 1 : 0;
  fs.writeFileSync(entry, source.slice(0, cut) + line + source.slice(cut));
}
console.log(`[osint] hook installed in ${entry}`);

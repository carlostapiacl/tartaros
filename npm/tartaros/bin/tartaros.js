#!/usr/bin/env node
"use strict";
// npm's `bin` for @carlostapiacl/tartaros: run the platform's binary with the
// same arguments and stdio, and exit the way it exited. Callers that want to
// skip node can run binaryPath() from the package directly.

const { spawnSync } = require("child_process");
const { binaryPath } = require("..");

// The binary did not start: for `run` that is tartaros not running the command
// (125, docs/interface.md § Exit codes); for any other subcommand, 1.
const notRun = process.argv[2] === "run" ? 125 : 1;

let bin;
try {
  bin = binaryPath();
} catch (e) {
  console.error(`tartaros: ${e.message}`);
  process.exit(notRun);
}

const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
  console.error(`tartaros: cannot run ${bin}: ${r.error.message}`);
  process.exit(notRun);
}
if (r.signal) {
  process.kill(process.pid, r.signal);
}
process.exit(r.status ?? notRun);

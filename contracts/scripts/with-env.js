// Cross-platform "KEY=value command" for npm scripts (Windows cmd has no inline env syntax).
// Usage: node scripts/with-env.js KEY=value [KEY=value ...] -- <command> [args ...]
const { spawn } = require("child_process");

const args = process.argv.slice(2);
const sep = args.indexOf("--");
const env = { ...process.env };
for (const pair of args.slice(0, sep)) {
  const i = pair.indexOf("=");
  env[pair.slice(0, i)] = pair.slice(i + 1);
}
const [cmd, ...cmdArgs] = args.slice(sep + 1);

const child = spawn(cmd, cmdArgs, { stdio: "inherit", shell: true, env });
child.on("exit", (code) => process.exit(code ?? 0));

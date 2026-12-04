#!/usr/bin/env node
import { runCliCommand } from './commands.js';

async function main(): Promise<void> {
  const result = await runCliCommand(process.argv.slice(2));
  if (result.stdout) {
    process.stdout.write(result.stdout);
  }
  if (result.stderr) {
    process.stderr.write(result.stderr);
  }
  process.exitCode = result.exitCode;
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`claudedeck error: ${message}\n`);
  process.exitCode = 1;
});

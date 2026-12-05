#!/usr/bin/env node
import * as os from 'node:os';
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
  const rawMessage = err instanceof Error ? err.message : String(err);
  const home = os.homedir().replace(/[\\/]+$/, '');
  const safeMessage =
    home.length > 1 ? rawMessage.split(home).join('<redacted-home>') : rawMessage;
  process.stderr.write(`claudedeck error: ${safeMessage}\n`);
  process.exitCode = 1;
});

#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const { arch, platform } = process;
const windows = platform === 'win32';
const gnu = platform === 'linux' && process.report.getReport().header.glibcVersionRuntime;
const supported = windows ? arch === 'x64' : ['arm64', 'x64'].includes(arch) && (platform === 'darwin' || gnu);
if (!supported) {
  console.error(`ael: unsupported platform (${platform}/${arch}). Use Windows x64, macOS, or glibc Linux.`);
  process.exit(1);
}

const pkg = `@0xff-ai/ael-${platform}-${arch}${gnu ? '-gnu' : ''}`;
let binary;
try {
  binary = createRequire(import.meta.url).resolve(`${pkg}/bin/${windows ? 'ael.exe' : 'ael'}`);
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') throw error;
  console.error(`ael: missing ${pkg}. Reinstall @0xff-ai/ael with optional dependencies enabled.`);
  process.exit(1);
}

const FORWARDED = ['SIGINT', 'SIGTERM', 'SIGHUP'];
const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit' });

if (windows) {
  // Windows delivers console events to both processes. Wait for the native shutdown.
  process.on('SIGINT', () => {});
  process.on('SIGBREAK', () => {});
} else {
  // Forward termination signals instead of dying first and orphaning the native process.
  for (const signal of FORWARDED) {
    process.on(signal, () => {
      if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    });
  }
}

child.on('error', (error) => {
  console.error(`ael: ${error.message}`);
  process.exitCode = 1;
});

child.on('exit', (code, signal) => {
  if (signal && !windows) {
    // Re-raise the child's terminating signal on ourselves so callers observe the same status.
    // Drop the forwarding handlers first, otherwise this signal would re-enter them.
    for (const name of FORWARDED) process.removeAllListeners(name);
    process.kill(process.pid, signal);
  } else {
    process.exitCode = code ?? 1;
  }
});

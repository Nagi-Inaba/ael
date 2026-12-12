import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');

const native = process.argv[2] ? resolve(process.argv[2]) : fileURLToPath(new URL('../../target/debug/ael.exe', import.meta.url));
const staging = fileURLToPath(new URL('./stage-packages.mjs', import.meta.url));
const temporary = await realpath(tmpdir());
const root = await mkdtemp(join(temporary, 'ael npm win32-'));
const env = { ...process.env, AEL_NO_DAEMON: '1' };
const run = (file, args) => spawnSync(file, args, { cwd: root, env, encoding: 'utf8' });

try {
  const binaries = join(root, 'binaries');
  for (const target of ['aarch64-apple-darwin', 'x86_64-apple-darwin', 'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu']) {
    const dir = join(binaries, target);
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'ael'), 'Unix artifact placeholder');
  }
  const win = join(binaries, 'x86_64-pc-windows-msvc');
  await mkdir(win);
  const stageArgs = [staging, '--version', '2.3.4', '--binaries-dir', binaries];
  execFileSync(process.execPath, stageArgs, { cwd: root, env });
  const unixWrapper = JSON.parse(await readFile(join(root, 'dist', 'npm', 'ael', 'package.json'), 'utf8'));
  assert.equal(Object.keys(unixWrapper.optionalDependencies).length, 4);
  assert.equal(unixWrapper.optionalDependencies['@0xff-ai/ael-win32-x64'], undefined);
  await copyFile(native, join(win, 'ael.exe'));
  execFileSync(process.execPath, stageArgs, { cwd: root, env });

  const modules = join(root, 'node_modules');
  const scope = join(modules, '@0xff-ai');
  await mkdir(modules);
  await rename(join(root, 'dist', 'npm'), scope);
  const manifest = async (pkg) => JSON.parse(await readFile(join(scope, pkg, 'package.json'), 'utf8'));
  const wrapper = await manifest('ael');
  const pkg = await manifest('ael-win32-x64');
  assert.equal(Object.keys(wrapper.optionalDependencies).length, 5);
  assert.equal(pkg.name, '@0xff-ai/ael-win32-x64');
  assert.equal(wrapper.optionalDependencies[pkg.name], pkg.version);
  assert.deepEqual(pkg.os, ['win32']);
  assert.deepEqual(pkg.cpu, ['x64']);
  assert.equal(pkg.libc, undefined);

  const shim = join(scope, 'ael', wrapper.bin.ael);
  const executable = join(scope, 'ael-win32-x64', 'bin', 'ael.exe');
  const expectedVersion = run(native, ['--version']);
  const actualVersion = run(process.execPath, [shim, '--version']);
  assert.equal(actualVersion.status, 0, actualVersion.stderr);
  assert.equal(actualVersion.stdout, expectedVersion.stdout);
  const workspace = join(root, 'workspace with spaces');
  await mkdir(workspace);
  const init = run(process.execPath, [shim, '--root', workspace, 'init', '--name', 'wrapper_fixture']);
  assert.equal(init.status, 0, init.stderr);
  assert.match(await readFile(join(workspace, '.ael', 'kcl.mod'), 'utf8'), /name = "wrapper_fixture"/);

  const unknown = ['--no-such-ael-option'];
  const invalid = run(process.execPath, [shim, ...unknown]);
  assert.equal(invalid.status, 2, invalid.stderr);
  assert.equal(invalid.status, run(native, unknown).status);

  await rm(executable);
  const missing = run(process.execPath, [shim, '--version']);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /missing @0xff-ai\/ael-win32-x64/);
  console.log('Windows npm staging, native launch, argument forwarding, exit status, and missing binary passed');
} finally {
  assert.equal(dirname(await realpath(root)), temporary);
  await rm(root, { recursive: true, force: true });
}

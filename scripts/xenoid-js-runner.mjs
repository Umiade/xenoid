#!/usr/bin/env node
import { Console } from 'node:console';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

const args = process.argv.slice(2);
const script = args[0];
const mode = args.includes('--execute') ? 'execute' : 'plan';
const endpointArg = args.find(a => a.startsWith('--endpoint='));
const endpoint = endpointArg ? endpointArg.slice('--endpoint='.length) : 'http://127.0.0.1:18765';
if (!script || script.startsWith('-') || (args.includes('--plan') && args.includes('--execute')) ||
    args.slice(1).some(arg => !['--plan', '--execute'].includes(arg) && !arg.startsWith('--endpoint='))) {
  console.error('usage: xenoid-js-runner.mjs <task.js> [--plan | --execute] [--endpoint=http://127.0.0.1:18765]');
  process.exit(64);
}
// Task diagnostics must not corrupt the machine-readable result on stdout.
globalThis.console = new Console({stdout: process.stderr});
const calls = [];
const controller = new AbortController();
let failure;
let token;
let timer;
const MAX_CALLS = 8192;
const keyCodes = new Map([
  ['power', 116], ['volume-up', 115], ['volumeup', 115], ['volume-down', 114], ['volumedown', 114],
  ['back', 158], ['home', 172], ['app-switch', 580], ['appswitch', 580], ['enter', 28], ['backspace', 14],
]);
function checkFailure() {
  if (failure) throw failure;
  controller.signal.throwIfAborted();
}
function record(call) {
  checkFailure();
  if (calls.length >= MAX_CALLS) {
    failure = new Error('automation_call_limit');
    throw failure;
  }
  calls.push(call);
}
async function post(path, body) {
  checkFailure();
  if (mode !== 'execute') return { ok: true, planned: true, path, body };
  try {
    const res = await fetch(endpoint + path, {
      method: 'POST',
      headers: {'content-type': 'application/json', 'X-Xenoid-Token': token},
      body: JSON.stringify(body ?? {}),
      signal: controller.signal,
      redirect: 'error',
    });
    const result = await res.json();
    if (!res.ok || result?.ok !== true) throw new Error('automation_action_failed');
    return result;
  } catch (error) {
    failure = error;
    throw error;
  }
}
async function uiAction(op, args) {
  // Capture the JSON arguments now; tasks may reuse and mutate their selector objects.
  const body = JSON.parse(JSON.stringify({op, ...args}));
  record({...body, op: `ui.${op}`});
  return mode === 'plan' ? {ok: true, planned: true} : post('/ui/action', body);
}
const ui = {
  async find(selector) { return (await uiAction('find', {selector})).node ?? null; },
  async waitFor(selector, timeoutMs = 5000) {
    return (await uiAction('waitFor', {selector, timeoutMs})).node ?? null;
  },
  async exists(selector) { return (await uiAction('exists', {selector})).exists === true; },
  async tap(selector) { return uiAction('tap', {selector}); },
  async longPress(selector, durationMs = 600) {
    return uiAction('longPress', {selector, durationMs});
  },
  async inputText(selector, text) { return uiAction('inputText', {selector, text}); },
  async scroll(direction) { return uiAction('scroll', {direction}); },
};
async function deviceKey(op, name) {
  const keyCode = typeof name === 'string' ? keyCodes.get(name.toLowerCase()) : undefined;
  if (keyCode === undefined) {
    failure = new Error('automation_action_failed');
    throw failure;
  }
  record({op: `device.${op}`, name});
  return post('/input/key', {keyCode});
}
const device = {
  async key(name) { return deviceKey('key', name); },
  async back() { return deviceKey('back', 'back'); },
  async home() { return deviceKey('home', 'home'); },
};
const xenoid = {
  ui, device,
  async tap(x, y) { record({op:'tap', x, y}); return post('/input/tap', {x, y}); },
  async swipe(x1, y1, x2, y2, durationMs = 300) {
    const body = {x1, y1, x2, y2, durationMs};
    record({op:'swipe', ...body});
    return post('/input/swipe', body);
  },
  async sleep(ms) {
    record({op:'sleep', ms});
    if (mode === 'execute') await sleep(ms, undefined, {signal: controller.signal});
    checkFailure();
    return {ok:true, sleepMs:ms};
  },
  async shell(command) { record({op:'shell', command}); return post('/root/exec', {command}); },
  async launch(component) { record({op:'launch', component}); return post('/app/launch', {component}); },
  async install(path) { record({op:'install', path}); return post('/app/install', {path}); },
  async uninstall(packageName) {
    record({op:'uninstall', package: packageName});
    return post('/app/uninstall', {package: packageName});
  },
  async set(field, value) { record({op:'set', field, value}); return post('/fingerprint/set', {field, value}); },
};
try {
  if (mode === 'execute') {
    const credential = readFileSync(0);
    token = credential.toString('ascii');
    credential.fill(0);
    if (!/^[0-9a-f]{32}$/.test(token)) throw new Error('automation_auth_unavailable');
  }
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error('automation_timeout'));
    }, 30000);
  });
  const task = async () => {
    const mod = await import(pathToFileURL(script).href);
    if (typeof mod.default !== 'function') throw new Error('automation_script_invalid');
    const result = await mod.default(xenoid, {ui, device});
    checkFailure();
    if (result?.ok === false) throw new Error('automation_task_failed');
    return result;
  };
  const result = await Promise.race([task(), timeout]);
  clearTimeout(timer);
  await new Promise(resolve => process.stdout.write(JSON.stringify({ok:true, mode, calls, result}, null, 2) + '\n', resolve));
  process.exit(0);
} catch (error) {
  clearTimeout(timer);
  controller.abort();
  const code = controller.signal.aborted && error?.name === 'AbortError'
    ? 'automation_timeout' : error?.message;
  await new Promise(resolve => process.stdout.write(JSON.stringify({ok:false, error:/^automation_[a-z_]+$/.test(code) ? code : 'automation_script_failed', calls}, null, 2) + '\n', resolve));
  process.exit(1);
}

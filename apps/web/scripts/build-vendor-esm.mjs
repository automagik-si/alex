#!/usr/bin/env node
/**
 * Build single-instance React 19 + `@alex/sdk` browser ESM vendor bundle via Bun.
 *
 * Emits:
 *   dist/vendor/react.js           (explicit named ESM re-exports for CJS React 19!)
 *   dist/vendor/jsx-runtime.js     (explicit named ESM re-exports: Fragment, jsx, jsxs)
 *   dist/vendor/react-dom-client.js(explicit named ESM re-exports: createRoot, hydrateRoot)
 *   dist/vendor/alex-sdk.js        (@alex/sdk runtime, hooks, DisposableScope, UI primitives)
 *   dist/vendor/chunk-*.js         (shared single-instance React runtime chunk)
 *   dist/vendor/tokens.css         (Alexandria design tokens for sandboxed iframes)
 *
 * Why explicit named re-exports?
 * React 19 ships CJS (`react/cjs/react.production.js`). A naive `export * from "react"`
 * emits only `export default ...` under ESM bundling, which fails in native browser ESM
 * with `The requested module 'react' does not provide an export named 'useState'`.
 */

import { spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readdir, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

if (!process.versions.bun) {
  const res = spawnSync('bun', [fileURLToPath(import.meta.url), ...process.argv.slice(2)], {
    stdio: 'inherit',
    env: {
      ...process.env,
      BUN_INSTALL_CACHE_DIR: process.env.BUN_INSTALL_CACHE_DIR || '/tmp/bun-cache',
    },
  });
  process.exit(res.status ?? 1);
}

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(SCRIPT_DIR, '..');
const OUT_DIR = path.join(WEB_ROOT, 'dist', 'vendor');
const SDK_ENTRY = path.join(WEB_ROOT, 'src', 'sdk', 'index.ts');
const TOKENS_CSS = path.join(WEB_ROOT, 'src', 'styles', 'tokens.css');

const REACT_SHIM = `import React from 'react';
export default React;
export const {
  Children,
  Component,
  Fragment,
  Profiler,
  PureComponent,
  StrictMode,
  Suspense,
  act,
  cache,
  cloneElement,
  createContext,
  createElement,
  createRef,
  forwardRef,
  isValidElement,
  lazy,
  memo,
  startTransition,
  use,
  useActionState,
  useCallback,
  useContext,
  useDebugValue,
  useDeferredValue,
  useEffect,
  useId,
  useImperativeHandle,
  useInsertionEffect,
  useLayoutEffect,
  useMemo,
  useOptimistic,
  useReducer,
  useRef,
  useState,
  useSyncExternalStore,
  useTransition,
  version,
} = React;
`;

const JSX_RUNTIME_SHIM = `import jsxRuntime from 'react/jsx-runtime';
export default jsxRuntime;
export const { Fragment, jsx, jsxs } = jsxRuntime;
`;

const REACT_DOM_CLIENT_SHIM = `import ReactDOMClient from 'react-dom/client';
export default ReactDOMClient;
export const { createRoot, hydrateRoot } = ReactDOMClient;
`;

const ALEX_SDK_SHIM = `export * from ${JSON.stringify(SDK_ENTRY)};
`;

const startedAt = performance.now();
const stageDir = await mkdtemp(path.join(WEB_ROOT, '.vendor-esm-stage-'));

try {
  const reactEntry = path.join(stageDir, 'react.js');
  const jsxEntry = path.join(stageDir, 'jsx-runtime.js');
  const reactDomClientEntry = path.join(stageDir, 'react-dom-client.js');
  const alexSdkEntry = path.join(stageDir, 'alex-sdk.js');

  await Promise.all([
    writeFile(reactEntry, REACT_SHIM, 'utf8'),
    writeFile(jsxEntry, JSX_RUNTIME_SHIM, 'utf8'),
    writeFile(reactDomClientEntry, REACT_DOM_CLIENT_SHIM, 'utf8'),
    writeFile(alexSdkEntry, ALEX_SDK_SHIM, 'utf8'),
  ]);

  await rm(OUT_DIR, { recursive: true, force: true });
  await mkdir(OUT_DIR, { recursive: true });

  const buildResult = await Bun.build({
    entrypoints: [reactEntry, jsxEntry, reactDomClientEntry, alexSdkEntry],
    outdir: OUT_DIR,
    root: stageDir,
    format: 'esm',
    target: 'browser',
    splitting: true,
    minify: true,
    sourcemap: 'none',
    define: {
      'process.env.NODE_ENV': '"production"',
    },
  });

  if (!buildResult.success) {
    for (const log of buildResult.logs) {
      console.error(log);
    }
    process.exit(1);
  }

  await copyFile(TOKENS_CSS, path.join(OUT_DIR, 'tokens.css'));

  // Self-verify native ESM named exports & single-instance React identity!
  const [reactMod, jsxMod, rdcMod, sdkMod] = await Promise.all([
    import(pathToFileURL(path.join(OUT_DIR, 'react.js')).href),
    import(pathToFileURL(path.join(OUT_DIR, 'jsx-runtime.js')).href),
    import(pathToFileURL(path.join(OUT_DIR, 'react-dom-client.js')).href),
    import(pathToFileURL(path.join(OUT_DIR, 'alex-sdk.js')).href),
  ]);

  const requiredReactHooks = [
    'useState',
    'useEffect',
    'useCallback',
    'useMemo',
    'useRef',
    'useContext',
    'useReducer',
    'createElement',
    'createContext',
    'Fragment',
  ];
  for (const name of requiredReactHooks) {
    if (reactMod[name] === undefined) {
      throw new Error(`dist/vendor/react.js missing named ESM export "${name}"`);
    }
  }
  if (typeof jsxMod.jsx !== 'function' || typeof jsxMod.jsxs !== 'function') {
    throw new Error('dist/vendor/jsx-runtime.js missing named exports jsx/jsxs');
  }
  if (typeof rdcMod.createRoot !== 'function') {
    throw new Error('dist/vendor/react-dom-client.js missing named export createRoot');
  }
  if (reactMod.Fragment !== jsxMod.Fragment) {
    throw new Error('React instance mismatch between react.js and jsx-runtime.js');
  }
  for (const sym of [
    'definePlugin',
    'DisposableScope',
    'createBrokerClient',
    'bootstrapSandboxPlugin',
    'Card',
    'Metric',
    'DataTable',
    'Badge',
    'Button',
    'Stack',
    'SimpleChart',
  ]) {
    if (sdkMod[sym] === undefined) {
      throw new Error(`dist/vendor/alex-sdk.js missing export "${sym}"`);
    }
  }

  const files = (await readdir(OUT_DIR)).sort();
  let totalBytes = 0;
  for (const file of files) {
    const info = await stat(path.join(OUT_DIR, file));
    totalBytes += info.size;
  }

  const elapsedMs = Math.round(performance.now() - startedAt);
  console.log(
    `build-vendor-esm: OK (${files.length} files, ${(totalBytes / 1024).toFixed(1)} KB, ${elapsedMs}ms): ${files.join(', ')}`,
  );
} finally {
  await rm(stageDir, { recursive: true, force: true });
}

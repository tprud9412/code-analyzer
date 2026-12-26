"""프로토타입 오염 표본. RUN 은 모든 객체로 번지는 자리, NOT 은 새로 만든 표나 한 겹짜리 표에 담아 그 객체 하나에만 남는 자리"""

SRC = {
    'app': {
        'package.json': """{"name": "app", "main": "a.js", "dependencies": {"express": "4"}}""",
        'deep.js': """const express = require('express');
const app = express();
app.use(express.json());
function merge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
app.post('/merge', (req, res) => { const conf = {}; merge(conf, req.body); res.json(conf); }); // RUN merge
function setPath(obj, path, value) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!cur[parts[i]]) cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  cur[parts[parts.length - 1]] = value; // RUN walk
}
app.post('/path', (req, res) => { const conf = {}; setPath(conf, req.body.path, req.body.value); res.json(conf); });
""",
        'flat.js': """const express = require('express');
const app = express();
app.use(express.json());
const counts = {};
function canonical(params) {
  const out = {};
  for (const [k, v] of Object.entries(params)) { out[k] = String(v); }
  return out;
}
function pick(src) {
  return Object.keys(src).reduce((acc, key) => { acc[key] = src[key]; return acc; }, {});
}
function deepCopy(target, source) {
  const output = { ...target };
  for (const key of Object.keys(source)) {
    output[key] = source[key] && typeof source[key] === 'object' ? deepCopy(target[key] || {}, source[key]) : source[key];
  }
  return output;
}
class Hub {
  constructor() { this.opts = {}; }
  connect(t) { for (const k of Object.keys(t)) { this.opts[k] = t[k]; } return this.client.connect(t); }
}
function hit(id) {
  const now = Date.now();
  const one = counts[id];
  if (!one) { counts[id] = { n: 1, at: now }; return true; }
  one.n += 1;
  return one.n < 5;
}
app.post('/canon', (req, res) => { res.json(canonical(req.body)); }); // NOT canon
app.post('/pick', (req, res) => { res.json(pick(req.body)); }); // NOT pick
app.post('/copy', (req, res) => { res.json(deepCopy({}, req.body)); }); // NOT copy
app.post('/hub', (req, res) => { const h = new Hub(); res.json(h.connect(req.body)); }); // NOT hub
app.post('/hit', (req, res) => { res.json(hit(req.body.id)); }); // NOT hit
""",
        'rows.ts': """import express from 'express';
const app = express();
function update(rows: Record<string, unknown>[], index: number, field: string, value: unknown) {
  const next = [...rows];
  next[index][field] = value; // NOT rows
  return next;
}
function mergeConfig<T>(target: T, source: any, depth = 0): T {
  for (const key in source) {
    if (typeof (source as any)[key] === 'object') {
      if (!(target as any)[key]) Object.assign(target as any, { [key]: {} });
      mergeConfig((target as any)[key], (source as any)[key], depth + 1);
    } else {
      (target as any)[key] = (source as any)[key]; // RUN cast
    }
  }
  return target;
}
app.post('/conf', (req, res) => { res.json(mergeConfig({}, req.body)); });
""",
        'more.js': """const express = require('express');
const app = express();
app.use(express.json());
const deepExtend = (dst, src) => {
  Object.keys(src).forEach((k) => {
    if (dst[k] && typeof src[k] === 'object') deepExtend(dst[k], src[k]);
    else dst[k] = src[k]; // RUN arrow
  });
  return dst;
};
function assignIn(root, dotted, value) {
  dotted.split('.').reduce((node, part, i, all) => {
    if (i === all.length - 1) node[part] = value; // RUN reduce
    else node[part] = node[part] || {};
    return node[part];
  }, root);
}
function insert(tree, words) {
  let node = tree;
  for (const w of words) { node = node.kids[w] = node.kids[w] || { kids: {} }; } // RUN tree
}
function group(list) {
  const by = {};
  list.forEach((item) => { by[item.kind] = by[item.kind] || []; by[item.kind].push(item); }); // NOT group
  return by;
}
function label(rows, key, value) {
  for (let i = 0; i < rows.length; i++) { const row = rows[i]; row[key] = value; } // NOT label
}
function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor') continue;
    if (typeof source[key] === 'object' && target[key]) safeMerge(target[key], source[key]);
    else target[key] = source[key]; // NOT blocked
  }
}
app.post('/x', (req, res) => {
  deepExtend({}, req.body); assignIn({}, req.body.path, req.body.value); insert({ kids: {} }, req.body.words);
  group(req.body.list); label(req.body.rows, req.body.key, 1); safeMerge({}, req.body);
  res.end();
});
""",
        'patch.ts': """const parsePath = (path: string) => {
  if (path.substring(0, 1) !== '/') throw new Error('bad path');
  return path.slice(1).split('/').map((p) => p.replace(/~1/g, '/')); // RUN split
};
const get = (obj: unknown, parts: string[]): unknown => parts.reduce((acc: unknown, key) => (acc as Record<string, unknown>)[key], obj);
export const add = (obj: unknown, path: string, value: unknown) => {
  const parts = parsePath(path);
  const last = parts.pop() as string;
  const parent = get(obj, parts);
  const existing = (parent as Record<string, unknown>)[last];
  (parent as Record<string, unknown>)[last] = structuredClone(value);
  return existing;
};
""",
        'patch_ok.ts': """const parseKeys = (path: string) => {
  const parts = path.slice(1).split('/').map((p) => p.replace(/~1/g, '/')); // NOT split
  if (parts.some((p) => p === '__proto__' || p === 'constructor' || p === 'prototype')) throw new Error('bad path');
  return parts;
};
const find = (obj: unknown, parts: string[]): unknown => parts.reduce((acc: unknown, key) => (acc as Record<string, unknown>)[key], obj);
export const put = (obj: unknown, path: string, value: unknown) => {
  const parts = parseKeys(path);
  const last = parts.pop() as string;
  const parent = find(obj, parts);
  (parent as Record<string, unknown>)[last] = structuredClone(value);
};
""",
        'store.js': """const express = require('express');
const app = express();
app.use(express.json());
const boxes = {};
app.post('/two', (req, res) => {
  boxes[req.body.a][req.body.b] = req.body.c; // RUN two
  res.end();
});
app.post('/one', (req, res) => {
  boxes[req.body.a] = req.body.c; // NOT one
  res.end();
});
""",
    },
}

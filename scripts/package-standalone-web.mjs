import {access, cp} from 'node:fs/promises';

// Vinext's standalone emitter omits peers imported by its own server runtime.
// The nested npm install keeps React DOM's scheduler inside its package.
await access('dist/standalone/server.js');
for (const name of ['react', 'react-dom']) {
  await cp(`node_modules/${name}`, `dist/standalone/node_modules/${name}`, {recursive: true});
}

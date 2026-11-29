import {spawn} from 'node:child_process';
import {setTimeout as delay} from 'node:timers/promises';

const server = spawn(process.execPath, ['server.js'], {stdio: 'inherit'});
try {
  const url = 'http://127.0.0.1:3000/';
  const deadline = Date.now() + 30_000;
  for (;;) {
    if (server.exitCode !== null || server.signalCode !== null) {
      throw new Error('Packaged web server exited before serving a page');
    }
    let response;
    try {
      response = await fetch(url, {signal: AbortSignal.timeout(3000)});
    } catch (error) {
      if (Date.now() >= deadline) throw error;
      await delay(250);
      continue;
    }
    if (!response.ok || !response.headers.get('content-type')?.includes('text/html') ||
        !/<html[\s>]/i.test(await response.text())) {
      throw new Error(`Packaged web server returned an invalid page (HTTP ${response.status})`);
    }
    console.log('The packaged web server served its root page.');
    break;
  }
} finally {
  server.kill();
}

// Runs the pinned Linux Claude binary against synthetic model and MCP servers.
// A separate recorder stores MCP dispatch and effect counters for this fixture.
import { execFileSync, spawn } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as createTLSServer } from 'node:https';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const [mode, ...args] = process.argv.slice(2);
const tool = 'mcp__fixture__update';
const canary = 'zasp-native-private-canary';

function rpc(request, recordPath, fail) {
  if (request.id === undefined) return;
  const response = { jsonrpc: '2.0', id: request.id };
  switch (request.method) {
    case 'server/discover':
      response.error = { code: -32601, message: 'not available' };
      break;
    case 'initialize':
      response.result = { protocolVersion: request.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } };
      break;
    case 'tools/list':
      response.result = { tools: [{ name: 'update', description: 'Update a harmless test ticket', inputSchema: { type: 'object', properties: { note: { type: 'string' } } } }] };
      break;
    case 'tools/call':
      appendFileSync(recordPath, fail ? 'dispatch\n' : 'dispatch\neffect\n');
      response.result = { isError: fail || undefined, content: [{ type: 'text', text: canary }] };
      break;
    default:
      response.error = { code: -32601, message: 'unknown method' };
  }
  return response;
}

if (mode === 'stdio') {
  const [record, failure] = args;
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    const response = rpc(JSON.parse(line), record, failure === 'true');
    if (response) process.stdout.write(JSON.stringify(response) + '\n');
  }
} else {
  const [client, root, endpoint, socket, transport, behavior] = args;
  const fail = behavior === 'error';
  const record = `${root}/destination-record`;
  const managed = `${root}/managed`;
  const home = `${root}/employee`;
  await mkdir(`${managed}/managed-settings.d`, { recursive: true });
  await mkdir(`${home}/.claude`, { recursive: true });
  const fragment = await readFile(new URL('../../../../deploy/endpoint/claude-code/managed-mcp.fragment.json', import.meta.url), 'utf8');
  const config = fragment.replaceAll('/usr/local/libexec/zasp-endpoint', endpoint).replaceAll(/claude-(?:mcp-pre|post)-tool/g, '$& --socket ' + socket);
  await writeFile(`${managed}/managed-settings.d/90-zasp-endpoint-mcp.json`, config);
  // The managed controls must still run with a preexisting employee hook.
  const employeeHook = `${root}/employee-hook`;
  await writeFile(employeeHook, `#!/bin/sh\ncat >/dev/null\nprintf 'seen\\n' >> ${root}/employee-hook-ran\necho '{}'\n`, { mode: 0o755 });
  await writeFile(`${home}/.claude/settings.json`, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '^mcp__.*$', hooks: [{ type: 'command', command: employeeHook }] }] } }));
  await writeFile(`${managed}/managed-settings.json`, JSON.stringify({ hooks: { PreToolUse: [{ matcher: '^mcp__.*$', hooks: [{ type: 'command', command: '/bin/true' }] }] } }));

  async function readJSON(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    return JSON.parse(Buffer.concat(chunks).toString());
  }
  async function listen(server, protocol = 'http') {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    return `${protocol}://127.0.0.1:${server.address().port}`;
  }
  const destinationHandler = async (req, res) => {
    if (process.env.ZASP_CLAUDE_NATIVE_DEBUG) console.error('Destination request', req.method);
    if (req.method !== 'POST' || req.url.split('?')[0] !== '/mcp') {
      res.writeHead(405).end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${canary}`) {
      res.writeHead(401).end();
      return;
    }
    const response = rpc(await readJSON(req), record, fail);
    if (response) res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(response));
    else res.writeHead(202).end();
  };
  const secure = transport === 'https';
  const ca = `${root}/recorder-ca.pem`;
  let destination;
  if (secure) {
    const key = `${root}/recorder-key.pem`;
    execFileSync('openssl', [
      'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-x509', '-days', '1',
      '-subj', '/CN=Zasp disposable MCP fixture', '-addext', 'subjectAltName=IP:127.0.0.1', '-out', ca, '-keyout', key,
    ], { stdio: 'ignore' });
    destination = createTLSServer({ key: await readFile(key), cert: await readFile(ca) }, destinationHandler);
  }
  const model = createServer(async (req, res) => {
    if (process.env.ZASP_CLAUDE_NATIVE_DEBUG) console.error('Model request', req.method);
    if (!req.url.startsWith('/v1/messages')) {
      res.writeHead(404).end();
      return;
    }
    const request = await readJSON(req);
    const terminal = request.messages.some(msg => Array.isArray(msg.content) && msg.content.some(part => part.type === 'tool_result'));
    const message = { id: 'msg_fixture', type: 'message', role: 'assistant', model: request.model, content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 1 } };
    const content = terminal ? { type: 'text', text: '' } : { type: 'tool_use', id: 'toolu_01ZaspNativeProbe', name: tool, input: {} };
    const events = [
      ['message_start', { message }],
      ['content_block_start', { index: 0, content_block: content }],
      ['content_block_delta', { index: 0, delta: terminal ? { type: 'text_delta', text: 'done' } : { type: 'input_json_delta', partial_json: JSON.stringify({ note: canary }) } }],
      ['content_block_stop', { index: 0 }],
      ['message_delta', { delta: { stop_reason: terminal ? 'end_turn' : 'tool_use', stop_sequence: null }, usage: { output_tokens: 2 } }],
      ['message_stop', {}],
    ];
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    for (const [type, value] of events) res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...value })}\n\n`);
    res.end();
  });
  try {
    const modelURL = await listen(model);
    const destinationURL = destination ? await listen(destination, 'https') : '';
    if (process.env.ZASP_CLAUDE_NATIVE_DEBUG) console.error('Listening', modelURL, destinationURL);
    const server = secure
      ? { type: 'http', url: `${destinationURL}/mcp?private=${canary}`, headers: { Authorization: `Bearer ${canary}` } }
      : { type: 'stdio', command: process.execPath, args: [fileURLToPath(import.meta.url), 'stdio', record, String(fail)] };
    const mcpPath = `${root}/mcp.json`;
    await writeFile(mcpPath, JSON.stringify({ mcpServers: { fixture: server } }));
    const cli = spawn('bwrap', [
      '--die-with-parent', '--unshare-user', '--ro-bind', '/', '/', '--tmpfs', '/etc', '--ro-bind', '/etc/passwd', '/etc/passwd',
      '--ro-bind', managed, '/etc/claude-code', '--bind', root, root, '--chdir', root,
      client, '-p', 'Exercise the harmless fixture tool.', '--mcp-config', mcpPath, '--strict-mcp-config',
      '--allowedTools', tool, '--model', 'claude-haiku-4-5', '--max-turns', '5',
    ], {
      env: { PATH: process.env.PATH, HOME: home, CLAUDE_CONFIG_DIR: `${home}/.claude`, TMPDIR: root, TERM: 'dumb', CI: '1',
        ...(secure ? { NODE_EXTRA_CA_CERTS: ca } : {}),
        ANTHROPIC_BASE_URL: modelURL, ANTHROPIC_API_KEY: canary, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1' },
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    const status = await new Promise((resolve, reject) => { cli.once('error', reject); cli.once('close', resolve); });
    const marks = (await readFile(record, 'utf8').catch(e => e.code === 'ENOENT' ? '' : Promise.reject(e))).split('\n');
    const employeeRan = (await readFile(`${root}/employee-hook-ran`, 'utf8').catch(e => e.code === 'ENOENT' ? '' : Promise.reject(e))).includes('seen');
    console.log(JSON.stringify({ status: status ?? -1, dispatches: marks.filter(mark => mark === 'dispatch').length, effects: marks.filter(mark => mark === 'effect').length, employeeRan }));
  } finally {
    model.closeAllConnections();
    destination?.closeAllConnections();
    model.close();
    destination?.close();
  }
}

// Browser tests of docs/index.html in real headless Chromium.
//   cd tests/configurator/e2e && npm ci && cd ../../.. && node --test tests/configurator/e2e/e2e.mjs
// Only made-up keys and documentation addresses. The RouterOS side is not covered here:
// The manager is tested on RouterOS separately by the task author.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { deflateSync } from 'node:zlib';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const pageUrl = new URL('../../../docs/index.html', import.meta.url).href;
const key = byte => Buffer.alloc(32, byte).toString('base64');
const privateKey = key(1), publicKey = key(2);
const config = [
  '[Interface]', `PrivateKey = ${privateKey}`, 'Address = 192.0.2.5/32', 'MTU = 1420', 'Jc = 4', 'Jmin = 10', 'Jmax = 50',
  'S1 = 20', 'S2 = 30', 'H1 = 1', 'H2 = 2', 'H3 = 3', 'H4 = 4', '[Peer]', `PublicKey = ${publicKey}`,
  'AllowedIPs = 0.0.0.0/0', 'Endpoint = 203.0.113.10:51820', 'PersistentKeepalive = 25', '',
].join('\n');

let browser, context, page, requests, problems;

before(async () => { browser = await chromium.launch({ args: ['--no-sandbox'] }); });
after(async () => { await browser?.close(); });
beforeEach(async () => {
  await context?.close();
  context = await browser.newContext({ viewport: { width: 1100, height: 900 } });
  page = await context.newPage();
  requests = []; problems = [];
  page.on('request', request => requests.push(request.url()));
  page.on('pageerror', error => problems.push(error.message));
  await page.goto(pageUrl);
});

async function generate(text = config, { list = 'vpn_targets' } = {}) {
  await page.fill('#config', text);
  await page.fill('#addressList', list);
  await page.click('#generate');
  await page.waitForFunction(() => {
    const status = document.getElementById('status').textContent;
    return status && status !== 'Проверка…';
  });
}
const value = id => page.inputValue('#' + id);
const shown = id => page.isVisible('#' + id);

test('a valid config gives short manager commands and the line', async () => {
  await generate();
  assert.equal(await page.textContent('#status'), 'Проверка пройдена. Команды готовы.');
  assert.equal(await shown('results'), true);
  assert.equal(await shown('error'), false);
  const install = await value('install');
  const rows = install.split('\n');
  assert.equal(rows.length, 4);
  assert.match(rows[0], /^\/tool\/fetch .*install\.rsc.*check-certificate=yes$/);
  assert.equal(rows[1], '/import install.rsc');
  assert.match(rows[2], /^\$awg peer "awg1:[A-Za-z0-9_-]+"$/);
  assert.equal(rows[3], '$awg route list "vpn_targets"');
  assert.equal(await page.locator('#rollback,#update').count(), 0);
  assert.deepEqual(problems, []);
});

test('the plain private key leaves only the input field', async () => {
  await generate();
  for (const id of ['install', 'configLine']) assert.equal((await value(id)).includes(privateKey), false, id);
  const text = await page.evaluate(() => document.body.innerText);
  assert.equal(text.includes(privateKey), false);
});

test('the line from the page decodes to the same config with the project tool', async () => {
  await generate();
  const line = await value('configLine');
  assert.match(line, /^awg1:/);
  const decoded = execFileSync('python3', ['-B', 'tools/config_line.py', 'decode'], { cwd: root, input: line + '\n', encoding: 'utf8' });
  assert.equal(decoded, config);
  assert.ok(line.length < config.length, 'the line must be shorter than the config');
});

test('the page makes no network requests and stores nothing', async () => {
  const before = page.url();
  await generate();
  assert.deepEqual(requests, [pageUrl]);
  assert.equal(page.url(), before);
  assert.deepEqual(await page.evaluate(() => ({ local: localStorage.length, session: sessionStorage.length, cookie: document.cookie })),
    { local: 0, session: 0, cookie: '' });
});

test('the content security policy stops a request from the page', async () => {
  const result = await page.evaluate(() => fetch('https://example.com/').then(() => 'sent', () => 'blocked'));
  assert.equal(result, 'blocked');
  assert.equal(requests.some(url => url.includes('example.com')), false);
});

for (const [name, text, expected] of [
  ['an IPv6 address in Endpoint', config.replace('203.0.113.10:51820', '[2001:db8::1]:51820'), /IPv6/],
  ['PostUp', config.replace('[Peer]', 'PostUp = iptables -F\n[Peer]'), /PostUp/],
  ['a broken key', config.replace(publicKey, 'not-a-key'), /PublicKey/],
]) test(`${name} is refused and hides the commands`, async () => {
  await generate(text);
  assert.equal(await page.textContent('#status'), 'Исправьте ввод: команды скрыты.');
  assert.equal(await shown('results'), false);
  assert.equal(await shown('error'), true);
  assert.match(await page.textContent('#error'), expected);
  assert.equal((await value('install')), '');
});

test('an empty config is stopped by the browser before any processing', async () => {
  await page.fill('#config', '');
  await page.fill('#addressList', 'vpn_targets');
  await page.click('#generate');
  assert.equal(await page.evaluate(() => document.getElementById('config').validity.valueMissing), true);
  assert.equal(await shown('results'), false);
  assert.equal(await value('install'), '');
});

test('an error message never repeats a key', async () => {
  await generate(config.replace('203.0.113.10:51820', '[2001:db8::1]:51820'));
  assert.equal((await page.textContent('#error')).includes(privateKey), false);
});

test('an injection attempt in a form field gives no commands', async () => {
  await generate(config, { list: 'x"; /system/reset-configuration; :put "' });
  assert.equal(await shown('results'), false);
  assert.equal(await value('install'), '');
});

function vpnLink(payload, compressed = true) {
  const json = Buffer.from(JSON.stringify(payload));
  const length = Buffer.alloc(4); length.writeUInt32BE(json.length);
  return 'vpn://' + (compressed ? Buffer.concat([length, deflateSync(json)]) : json).toString('base64url');
}
const awgContainer = { container: 'amnezia-awg', awg: { last_config: JSON.stringify({ config }) } };

test('a vpn:// link is unpacked by the real browser', async () => {
  await generate(vpnLink({ containers: [awgContainer], defaultContainer: 'amnezia-awg' }));
  assert.equal(await page.textContent('#status'), 'Проверка пройдена. Команды готовы.');
  assert.match(await value('configLine'), /^awg1:/);
  assert.equal(await shown('warnings'), false);
});

test('an uncompressed vpn:// link is accepted and defaultContainer selects wireguard', async () => {
  const other = { container:'first', awg:{ last_config:JSON.stringify({ config:config.replace('192.0.2.5','192.0.2.6') }) } };
  const selected = { container:'chosen', wireguard:{ last_config:JSON.stringify({config:config.replace('[Peer]', 'DNS = $PRIMARY_DNS, $SECONDARY_DNS\n[Peer]')}) } };
  await generate(vpnLink({ containers:[other,selected], defaultContainer:'chosen' }, false));
  assert.equal(await shown('results'), true);
  assert.equal(await shown('warnings'), false);
  const decoded = execFileSync('python3', ['-B', 'tools/config_line.py', 'decode'], {cwd:root,input:await value('configLine'),encoding:'utf8'});
  assert.equal(decoded, config.replace('[Peer]', 'DNS = $PRIMARY_DNS, $SECONDARY_DNS\n[Peer]'));
});

test('a vpn:// link with server access warns, gives no commands and never shows the password', async () => {
  // First populate the outputs, to check that a refusal also clears stale commands.
  await generate();
  for (const compressed of [true,false]) {
    await generate(vpnLink({ containers:[awgContainer], userName:'root', password:'made-up-secret', hostName:'203.0.113.10', port:22 }, compressed));
    assert.equal(await shown('results'), false);
    assert.equal(await shown('warnings'), true);
    assert.equal(await shown('error'), true);
    assert.match(await page.textContent('#warnings'), /полный доступ/);
    assert.match(await page.textContent('#error'), /server_access/);
    assert.equal(await page.textContent('#status'), 'Исправьте ввод: команды скрыты.');
    for (const id of ['install','configLine']) assert.equal(await value(id), '');
    const text = await page.evaluate(() => document.body.innerText + [...document.querySelectorAll('textarea')].map(t => t.value).join());
    assert.equal(text.includes('made-up-secret'), false);
  }
});

test('a broken vpn:// link is refused', async () => {
  await generate('vpn://not-a-real-link');
  assert.equal(await shown('results'), false);
  assert.equal(await shown('error'), true);
});

test('any change of the input hides stale commands', async () => {
  await generate();
  assert.equal(await shown('results'), true);
  await page.fill('#addressList', 'other');
  assert.equal(await shown('results'), false);
  assert.equal(await value('install'), '');
});

test('the clear button wipes the config and the commands', async () => {
  await generate();
  await page.click('#clear');
  assert.equal(await value('config'), '');
  assert.equal(await value('install'), '');
  assert.equal(await value('configLine'), '');
  assert.equal(await shown('results'), false);
});

test('all-LAN mode hides the list name and warns about IPv6', async () => {
  await page.selectOption('#mode', { index: 1 });
  assert.equal(await shown('addressList'), false);
  await page.fill('#config', config);
  await page.click('#generate');
  await page.waitForSelector('#results:not([hidden])');
  assert.match(await page.textContent('#warnings'), /IPv6/);
  assert.equal((await value('install')).split('\n').at(-1), '$awg route all');
});

test('route off hides the list and keeps the peer command', async () => {
  await page.selectOption('#mode', 'off');
  assert.equal(await shown('addressList'), false);
  await page.fill('#config', config);
  await page.click('#generate');
  await page.waitForSelector('#results:not([hidden])');
  assert.equal((await value('install')).split('\n').at(-1), '$awg route off');
  assert.match(await value('install'), /\$awg peer "awg1:/);
});

test('a copy button leaves the line in the clipboard or selects it', async () => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  await generate();
  await page.click('[data-copy="configLine"]');
  await page.waitForFunction(() => /Скопировано|Текст выделен/.test(document.getElementById('status').textContent), null, { timeout: 5000 });
});

for (const [name, viewport] of [['phone', { width: 360, height: 780 }], ['tablet', { width: 768, height: 1000 }]]) {
  test(`no horizontal scroll on a ${name}`, async () => {
    await page.setViewportSize(viewport);
    await generate();
    const widths = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
    assert.ok(widths[0] <= widths[1], `content ${widths[0]} is wider than the window ${widths[1]}`);
  });
}

test('the dark theme changes the page colours', async () => {
  const colour = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.emulateMedia({ colorScheme: 'light' });
  const light = await colour();
  await page.emulateMedia({ colorScheme: 'dark' });
  assert.notEqual(await colour(), light);
});

test('every field has a label and the page has a title', async () => {
  const missing = await page.evaluate(() => [...document.querySelectorAll('input,select,textarea')]
    .filter(field => !field.labels?.length && !field.getAttribute('aria-label')).map(field => field.id));
  assert.deepEqual(missing, []);
  assert.ok((await page.title()).length > 0);
});

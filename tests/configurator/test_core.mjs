import assert from 'node:assert/strict';
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { deflateSync, inflateRawSync } from 'node:zlib';
import {
  config, coreSource, html, loadCore, options, privateKey, publicKey,
  root, withInterface, zeroKey,
} from './helpers.mjs';

const api = loadCore();
const py = process.env.PYTHON || 'python3';

function rejectsConfig(text, line, field) {
  assert.throws(() => api.parseConfig(text), error => {
    assert.match(error.message, /[А-Яа-я]/u, 'Диагностика должна быть по-русски');
    assert.equal(typeof error.line, 'number');
    if (line !== undefined) assert.equal(error.line, line);
    if (field !== undefined) assert.equal(error.field, field);
    for (const secret of [privateKey, publicKey, zeroKey, 'SYNTHETIC_PRIVATE_VALUE']) {
      assert.ok(!String(error).includes(secret), 'Диагностика не раскрывает ключи');
    }
    return true;
  });
}

function generated(overrides = {}, text = config) {
  return api.generateCommands(
    api.parseConfig(text), api.validateOptions({ ...options, ...overrides }),
    api.encodeConfigLine(text),
  );
}

function vpnLink(value, { compressed = true, padding = false, text } = {}) {
  const data = Buffer.from(text === undefined ? JSON.stringify(value) : text);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const payload = compressed ? Buffer.concat([length, deflateSync(data)]) : data;
  const encoded = payload.toString('base64url');
  return 'vpn://' + encoded + (padding ? '='.repeat((4 - encoded.length % 4) % 4) : '');
}

test('core исполняется отдельно от DOM; CSP и офлайн-разделение скриптов', () => {
  assert.ok(api);
  for (const name of ['parseConfig', 'normalizeConfig', 'encodeConfigLine',
    'decodeVpnLink', 'validateOptions', 'generateCommands']) {
    assert.equal(typeof api[name], 'function', name);
  }
  assert.ok(html.includes('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\'">'));
  assert.match(html, /<script\s+id="ui"/);
  assert.doesNotMatch(coreSource, /\b(?:document|window|localStorage|sessionStorage)\s*[.(]/);
  assert.doesNotMatch(html, /<(?:script|link|img|iframe)\b[^>]*\b(?:src|href)\s*=/i);
  assert.doesNotMatch(html, /\b(?:localStorage|sessionStorage|XMLHttpRequest|WebSocket)\s*[.(]/);
  assert.doesNotMatch(html, /\bfetch\s*\(/);
  assert.match(html, /prefers-color-scheme\s*:\s*dark/);
  assert.match(coreSource, /https:\/\/kallyanbl4\.github\.io\/awg3\.1-mikrotik-native\/install\.rsc/);
  assert.match(html, /\/container\/envs/);
  assert.match(html, /\/export/);
  assert.match(html, /приватн[а-я]* ключ/u);
  assert.doesNotMatch(html, /id="(?:rollback|update|prefix|failure|imageUrl)"/);
});

test('валидный профиль, необязательные поля и синтаксис CPS', () => {
  const full = withInterface(config, [
    'ListenPort = 0', 'DNS = 192.0.2.53', 'Jc = 3', 'Jmin = 40', 'Jmax = 70',
    'S1 = 12', 'S2 = 12', 'S3 = 12', 'S4 = 12',
    'H1 = 100-199', 'H2 = 200', 'H3 = 300-399', 'H4 = 4294967295',
    `HeaderProtectionKey = ${publicKey}`, 'ContentPaddingAddition = 0-32',
    'RekeyAfterTime = 0-65535', 'RekeyTimeout = 5', 'RejectAfterTime = 180',
    'KeepaliveTimeout = 10', 'MaxHandshakeAttempts = 18',
    'RandomTrailers = true', 'DisableCookies = off',
    'I1 = <b 0xaAbB><rc 12><r 80><t>', 'I2 = <rd 4>', 'I3 = <r 0>',
    'I4 = ', 'I5 = < b 01 > < rc 0 >',
  ].join('\n')).replace('AllowedIPs =', `PresharedKey = ${zeroKey}\nPersistentKeepalive = 25\nAllowedIPs =`);
  const parsed = api.parseConfig(full);
  assert.equal(parsed.interface.Address, '192.0.2.5/32');
  assert.equal(parsed.peer.Endpoint, '203.0.113.10:51820');
  assert.equal(parsed.text, api.normalizeConfig(full));
  assert.ok(parsed.lines.PrivateKey > 0);
});

test('порядок секций свободный; комментарии, CRLF и пробелы безопасно нормализуются', () => {
  const reverse = config.slice(config.indexOf('[Peer]')) + config.slice(0, config.indexOf('[Peer]'));
  assert.ok(api.parseConfig(reverse));
  const text = '  # Комментарий  \r\n' + config.replaceAll('\n', '  \r\n');
  assert.equal(api.parseConfig(text).text, api.normalizeConfig(text));
  assert.equal(api.normalizeConfig('  x \t\r\ny\r\nz  '), '  x\ny\nz');
  assert.equal(api.normalizeConfig('DNS = one\rtwo\n'), 'DNS = one\rtwo\n', 'Внутренний CR не становится новой директивой');
  assert.equal(api.normalizeConfig('x\n'), 'x\n');
});

test('обязательные поля и секции', () => {
  for (const field of ['PrivateKey', 'Address', 'PublicKey', 'AllowedIPs', 'Endpoint']) {
    rejectsConfig(config.replace(new RegExp(`^${field} = .*\\n`, 'm'), ''), 0, field);
  }
  rejectsConfig(config.slice(config.indexOf('[Peer]')), 0, 'Interface');
  rejectsConfig(config.slice(0, config.indexOf('[Peer]')), 0, 'Peer');
  rejectsConfig('', 0);
});

test('секции, повторы, неизвестные поля и синтаксис отклоняются', () => {
  rejectsConfig(config.replace('[Interface]', '[Unknown]'), 1);
  rejectsConfig('[Interface]\n' + config, 2);
  rejectsConfig(config + '[Peer]\n', 9);
  rejectsConfig('PrivateKey = ' + privateKey + '\n' + config, 1);
  rejectsConfig(withInterface(config, 'Address = 192.0.2.6/32'), 5, 'Address');
  rejectsConfig(withInterface(config, 'PublicKey = ' + publicKey), 5, 'PublicKey');
  rejectsConfig(withInterface(config, 'Mystery = SYNTHETIC_PRIVATE_VALUE'), 5);
  rejectsConfig(withInterface(config, 'invalid syntax'), 5);
  rejectsConfig(withInterface(config, '\0invalid'), 5);
});

test('хуки wg-quick отклоняются с объяснением', () => {
  for (const hook of ['PreUp', 'PostUp', 'PreDown', 'PostDown']) {
    const text = withInterface(config, `${hook} = SYNTHETIC_PRIVATE_VALUE`);
    assert.throws(() => api.parseConfig(text), error => {
      assert.equal(error.line, 5);
      assert.match(error.message, /(?:поддерж|команд|хуки|скрипт|wg-quick)/iu);
      assert.ok(!error.message.includes('SYNTHETIC_PRIVATE_VALUE'));
      return true;
    });
  }
  for (const field of ['SaveConfig', 'Table']) rejectsConfig(withInterface(config, `${field} = true`), 5);
});

test('ключи: 32 байта, padding, алфавит, ненулевые PrivateKey/PublicKey', () => {
  const bad = [privateKey.slice(1), privateKey + '=', privateKey.replace('=', ''),
    privateKey.slice(0, 42) + 'B=', privateKey.replace('A', '_'), 'SYNTHETIC_PRIVATE_VALUE'];
  for (const value of bad) rejectsConfig(config.replace(privateKey, value), 2, 'PrivateKey');
  rejectsConfig(config.replace(privateKey, zeroKey), 2, 'PrivateKey');
  rejectsConfig(config.replace(publicKey, zeroKey), 6, 'PublicKey');
  assert.ok(api.parseConfig(withInterface(config, `HeaderProtectionKey = ${zeroKey}`)));
  assert.ok(api.parseConfig(config.replace('AllowedIPs =', `PresharedKey = ${zeroKey}\nAllowedIPs =`)));
});

test('Endpoint: строгий IPv4 или DNS-имя и ненулевой порт или диапазон', () => {
  for (const endpoint of ['203.0.113.10:0', '203.0.113.10:65536', '256.0.0.1:1',
    '203.00.113.10:1', '203.0.113.10', '203.0.113.10:+1', '[2001:db8::1]:1', ':1',
    '203.0.113.10:0-10', '203.0.113.10:100-50', 'bad_host.test:51820', '-bad.test:51820', 'a..b:51820']) {
    rejectsConfig(config.replace('203.0.113.10:51820', endpoint), 8, 'Endpoint');
  }
  assert.ok(api.parseConfig(config.replace('203.0.113.10:51820', 'vpn.example.test:51820')));
  assert.ok(api.parseConfig(config.replace('203.0.113.10:51820', 'vpn.example.test:51820-51900')));
  assert.ok(api.parseConfig(config.replace('203.0.113.10:51820', '203.0.113.10:51820-51900')));
});

test('CIDR: оба семейства, лимиты списков и строгий синтаксис', () => {
  assert.ok(api.parseConfig(config.replace('Address = 192.0.2.5/32', 'Address = 192.0.2.5/24, 2001:db8::5/128')
    .replace('AllowedIPs = 0.0.0.0/0', 'AllowedIPs = 0.0.0.0/0, ::/0')));
  for (const value of ['192.0.2.5', '192.0.2.5/33', '192.0.2.5/-1', '192.0.2.5/32,',
    '2001:db8::1/129', '2001:::1/128', '192.00.2.5/32', '']) {
    rejectsConfig(config.replace('192.0.2.5/32', value), 3, 'Address');
  }
  assert.ok(api.parseConfig(config.replace('192.0.2.5/32', Array(8).fill('192.0.2.5/32').join(', '))));
  rejectsConfig(config.replace('192.0.2.5/32', Array(9).fill('192.0.2.5/32').join(', ')), 3, 'Address');
  assert.ok(api.parseConfig(config.replace('0.0.0.0/0', Array(64).fill('198.51.100.0/24').join(','))));
  rejectsConfig(config.replace('0.0.0.0/0', Array(65).fill('198.51.100.0/24').join(',')), 7, 'AllowedIPs');
});

test('числа и диапазоны: верхние границы и десятичный синтаксис', () => {
  for (const [field, max] of [['ListenPort', 65535], ['Jc', 4294967295],
    ['Jmin', 65507], ['Jmax', 65507]]) {
    assert.ok(api.parseConfig(withInterface(config, `${field} = ${max}`)));
    for (const value of [max + 1, '-1', '+1', '1x', '1.0', '1-2', '']) {
      rejectsConfig(withInterface(config, `${field} = ${value}`), 5, field);
    }
  }
  for (const field of ['ContentPaddingAddition', 'RekeyAfterTime', 'RekeyTimeout',
    'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts']) {
    assert.ok(api.parseConfig(withInterface(config, `${field} = 0-65535`)));
    for (const value of ['65536', '4-3', '1-2-3', '-1', '1 - 2', '']) {
      rejectsConfig(withInterface(config, `${field} = ${value}`), 5, field);
    }
  }
  for (const field of ['RandomTrailers', 'DisableCookies']) {
    for (const value of ['on', 'off', 'true', 'false']) assert.ok(api.parseConfig(withInterface(config, `${field} = ${value}`)));
    for (const value of ['1', '0', 'True', 'yes', '']) rejectsConfig(withInterface(config, `${field} = ${value}`), 5, field);
  }
});

test('Jmin/Jmax проверяются только при Jc != 0', () => {
  assert.ok(api.parseConfig(withInterface(config, 'Jc = 0\nJmin = 100\nJmax = 1')));
  rejectsConfig(withInterface(config, 'Jc = 1\nJmin = 100\nJmax = 1'), 6, 'Jmin');
});

test('H: непересекающиеся диапазоны с учётом значений по умолчанию', () => {
  for (const field of ['H1', 'H2', 'H3', 'H4']) {
    for (const value of ['4294967296', '2-1', '-1', '1-2-3', '']) {
      rejectsConfig(withInterface(config, `${field} = ${value}`), 5, field);
    }
  }
  rejectsConfig(withInterface(config, 'H1 = 2'), 5, 'H1');
  rejectsConfig(withInterface(config, 'H1 = 100-200\nH2 = 200-300'), 5, 'H1');
  assert.ok(api.parseConfig(withInterface(config, 'H1 = 0\nH2 = 4294967295')));
});

test('S/MTU: минимумы, UDP capacity и nonce HeaderProtection', () => {
  for (const field of ['S1', 'S2', 'S3', 'S4']) {
    rejectsConfig(withInterface(config, `${field} = 65536`), 5, field);
    rejectsConfig(withInterface(config, `${field} = -1`), 5, field);
  }
  for (const [field, boundary] of [['S1', 65359], ['S2', 65415], ['S3', 65443]]) {
    assert.ok(api.parseConfig(withInterface(config, `${field} = ${boundary}`)));
    rejectsConfig(withInterface(config, `${field} = ${boundary + 1}`), 5, field);
  }
  assert.ok(api.parseConfig(config.replace('MTU = 1420', 'MTU = 68')));
  rejectsConfig(config.replace('MTU = 1420', 'MTU = 67'), 4, 'MTU');
  rejectsConfig(config.replace('MTU = 1420', 'MTU = 65536'), 4, 'MTU');
  rejectsConfig(config.replace('MTU = 1420', 'MTU = 1279').replace('0.0.0.0/0', '::/0'), 4, 'MTU');
  rejectsConfig(withInterface(config, 'S4 = 65000'), 4, 'MTU');
  rejectsConfig(withInterface(config, `HeaderProtectionKey = ${publicKey}`), 5, 'S1');
  const hp = withInterface(config, `HeaderProtectionKey = ${publicKey}\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 11`);
  rejectsConfig(hp, 9, 'S4');
});

test('CPS: неизвестные/неполные теги и суммарная вместимость UDP', () => {
  for (const value of ['plain', '<x 1>', '<t 1>', '<r -1>', '<r 4294967296>', '<r>',
    '<rc 1x>', '<rd 1-2>', '<b>', '<b 0x>', '<b 0x0>', '<b 0xgg>', '<r 1', '<r 1>>',
    '<r 65508>', '<r 65507><t>']) {
    for (let i = 1; i <= 5; i++) rejectsConfig(withInterface(config, `I${i} = ${value}`), 5, `I${i}`);
  }
  assert.ok(api.parseConfig(withInterface(config, 'I1 = <r 65507>')));
});

test('лимиты текста и строк проверяются до генерации', () => {
  rejectsConfig(withInterface(config, '#' + 'x'.repeat(4096)), 5);
  rejectsConfig('#' + 'x'.repeat(65536), 0);
  assert.ok(api.parseConfig(withInterface(config, '#' + 'x'.repeat(4095))));
});

test('словарь JS равен неизменяемым C-байтам', () => {
  const source = readFileSync(root + 'src/config_line.c', 'utf8');
  const declaration = source.match(/static const uint8_t nc_config_line_dictionary\[\]\s*=([\s\S]*?);/)[1];
  const dictionary = [...declaration.matchAll(/"(?:[^"\\]|\\.)*"/g)]
    .map(match => JSON.parse(match[0])).join('');
  assert.equal(api.DICTIONARY, dictionary);
});

test('awg1: fixed Huffman, dictionary LZ77, CRC и Python decode совпадают побайтно', () => {
  let seed = 0x31;
  const noise = Array.from({ length: 32000 }, () => {
    seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5;
    return String.fromCharCode(33 + ((seed >>> 0) % 90));
  }).join('');
  const fixtures = [config, config.replaceAll('\n', ' \t\r\n'),
    '# Синтетический UTF-8 комментарий\n' + config,
    withInterface(config, 'I1 = <b 0xaabb><r 100><t>\nJc = 3\nJmin = 40\nJmax = 70'),
    withInterface(config, Array.from({ length: 100 }, (_, n) => '# public synthetic comment ' + n).join('\n')),
    noise + noise.slice(0, 5000), 'x'.repeat(65536)];
  for (const fixture of fixtures) {
    const line = api.encodeConfigLine(fixture);
    assert.match(line, /^awg1:[A-Za-z0-9_-]+$/);
    const payload = Buffer.from(line.slice(5), 'base64url');
    assert.equal((payload[0] >> 1) & 3, 1, 'DEFLATE использует фиксированные коды');
    assert.deepEqual(inflateRawSync(payload.subarray(0, -4), { dictionary: Buffer.from(api.DICTIONARY) }), Buffer.from(api.normalizeConfig(fixture)));
    // Use an actual stdin fd: this sandbox's Node 26 cannot close a child's
    // stdin pipe reliably (spawnSync({input}) hangs even for read-to-EOF).
    mkdirSync(root + 'build/configurator', { recursive: true });
    const scratch = mkdtempSync(root + 'build/configurator/test-core-');
    const input = scratch + '/synthetic.line';
    writeFileSync(input, line, { mode: 0o600 });
    const fd = openSync(input, 'r');
    let result;
    try {
      result = spawnSync(py, ['-B', 'tools/config_line.py', 'decode'], {
        cwd: root, stdio: [fd, 'pipe', 'pipe'], timeout: 10000,
      });
    } finally {
      closeSync(fd); unlinkSync(input); rmdirSync(scratch);
    }
    assert.equal(result.status, 0, result.stderr?.toString());
    assert.deepEqual(result.stdout, Buffer.from(api.normalizeConfig(fixture)));
  }
  assert.ok(api.encodeConfigLine(config).length < Buffer.byteLength(config), 'LZ77 действительно сжимает профиль');
  const line = api.encodeConfigLine('123456789');
  assert.equal(Buffer.from(line.slice(5), 'base64url').subarray(-4).toString('hex'), 'cbf43926');
  assert.throws(() => api.encodeConfigLine('x'.repeat(65537)));
});

const vpnContainer = (text = config, protocol = 'awg', container = 'amnezia-' + protocol) =>
  ({ container, [protocol]: { last_config: JSON.stringify({ config:text }) } });

test('vpn://: общие Python/json/zlib эталоны клиента и формы совпадают побайтно', { timeout: 10000 }, async () => {
  const fixtures = JSON.parse(readFileSync(new URL('../fixtures/config-vpn.json', import.meta.url), 'utf8'));
  for (const vector of fixtures.records) {
    const decoded = await api.decodeVpnLink(vector.line);
    assert.equal(decoded.text, vector.text, vector.name);
    assert.ok(api.parseConfig(decoded.text), vector.name);
  }
  for (const vector of fixtures.failures) {
    await assert.rejects(api.decodeVpnLink(vector.line), error => {
      if (vector.reason === 'server_access') {
        assert.equal(error.reason, vector.reason, vector.name);
        assert.match(error.warnings.join(' '), /полный доступ/);
      }
      return true;
    }, vector.name);
  }
});

test('vpn://: сжатый и несжатый JSON, оба протокола и дополнение base64', { timeout: 10000 }, async () => {
  for (const compressed of [true, false]) for (const padding of [true, false]) for (const protocol of ['awg', 'wireguard']) {
    const link = vpnLink({ containers: [vpnContainer(config, protocol)] }, {compressed, padding});
    const decoded = await api.decodeVpnLink(link);
    assert.equal(decoded.text, config);
    assert.equal(decoded.warnings.length, 0);
    assert.ok(api.parseConfig(decoded.text));
    assert.match((await api.prepare(link, options)).install, /\$awg peer "awg1:/);
  }
});

test('vpn://: defaultContainer, затем первый awg, затем первый wireguard', { timeout: 10000 }, async () => {
  const first = config.replace('192.0.2.5', '192.0.2.6');
  const second = config.replace('192.0.2.5', '192.0.2.7');
  const containers = [vpnContainer(first, 'wireguard', 'wg'), vpnContainer(second, 'awg', 'a'), vpnContainer(config, 'awg', 'b')];
  for (const [defaultContainer, expected] of [['wg',first], ['b',config], ['a',second], ['missing',second], [undefined,second]]) {
    assert.equal((await api.decodeVpnLink(vpnLink({containers,defaultContainer}))).text, expected);
  }
  assert.equal((await api.decodeVpnLink(vpnLink({containers:[containers[0]]}))).text, first);
  assert.equal((await api.decodeVpnLink(vpnLink({containers:[{container:'bad'},...containers],defaultContainer:'bad'}))).text, second);
});

test('vpn://: неверные типы defaultContainer и протокола отклоняются как в клиенте', { timeout: 10000 }, async () => {
  for (const wrong of [null, true, 0, [], {}]) {
    await assert.rejects(api.decodeVpnLink(vpnLink({containers:[vpnContainer()],defaultContainer:wrong})), error => error.reason === 'json');
  }
  for (const protocol of ['awg', 'wireguard']) for (const wrong of [null, true, 0, '', []]) {
    for (const containers of [
      [{container:'wrong',[protocol]:wrong}, vpnContainer()],
      [vpnContainer(), {container:'wrong',[protocol]:wrong}],
      [{...vpnContainer(),[protocol]:wrong}],
    ]) {
      await assert.rejects(api.decodeVpnLink(vpnLink({containers})), error => error.reason === 'json');
    }
  }
});

test('vpn://: экранирование, unicode и DNS с заполнителями сохраняются', { timeout: 10000 }, async () => {
  const text = withInterface(config, 'DNS = $PRIMARY_DNS, $SECONDARY_DNS') + '# Пример \" \\\ \t 😀\n';
  const value = {containers:[vpnContainer(text)]};
  // Exercise both ordinary UTF-8 and JSON \uXXXX, including a surrogate pair.
  const escaped = JSON.stringify(value).replaceAll('Пример', '\\u041f\\u0440\\u0438\\u043c\\u0435\\u0440').replaceAll('😀', '\\ud83d\\ude00');
  for (const compressed of [true, false]) {
    const decoded = await api.decodeVpnLink(vpnLink(value, {text:escaped,compressed}));
    assert.equal(decoded.text, text);
    assert.ok(api.parseConfig(decoded.text));
  }
});

test('vpn://: данные доступа отклоняются до чтения конфига и нигде не выводятся', { timeout: 10000 }, async () => {
  const secret = 'SYNTHETIC_PASSWORD';
  for (const field of ['userName', 'password', 'sshKey', 'privateKey', 'ssh_password', 'SSH-Private-Key', 'keyPassword', 'privateKeyPassword']) {
    for (const containers of [[vpnContainer()], [{container:'amnezia-awg',awg:{last_config:'bad'}}], []]) {
      for (const decode of [link => api.decodeVpnLink(link), link => api.prepare(link, options)]) {
        await assert.rejects(decode(vpnLink({ [field]:secret, port:22, containers })), error => {
          assert.equal(error.reason, 'server_access');
          assert.match(error.warnings.join(' '), /полный доступ к серверу/);
          assert.match(error.warnings.join(' '), /команды не создаются/);
          assert.ok(!String(error).includes(secret));
          assert.ok(!JSON.stringify(error).includes(secret));
          return true;
        });
      }
    }
  }
});

test('vpn://: endpoint без учётных данных и пустые credentials не означают доступ к серверу', { timeout: 10000 }, async () => {
  const value = {hostName:'203.0.113.10', port:51820, userName:'', password:null, containers:[vpnContainer()]};
  assert.equal((await api.decodeVpnLink(vpnLink(value))).text, config);
  for (const password of [' ', 0, false, {}, []]) {
    await assert.rejects(api.decodeVpnLink(vpnLink({...value,password})), error => error.reason === 'server_access');
  }
});

test('vpn://: только строка last_config с JSON и готовым полем config', { timeout: 10000 }, async () => {
  const cases = [
    [{containers:[{container:'amnezia-awg',last_config:config}]}, 'no_awg_container'],
    [{containers:[{container:'amnezia-awg',awg:{last_config:{config}}}]}, 'last_config'],
    [{containers:[{container:'amnezia-awg',awg:{last_config:config}}]}, 'json'],
    [{containers:[{container:'amnezia-awg',awg:{last_config:'{}'}}]}, 'config_missing'],
    [{containers:[{container:'amnezia-awg',awg:{last_config:JSON.stringify({client_priv_key:privateKey})}}]}, 'config_missing'],
    [{containers:[{container:'openvpn',last_config:config}]}, 'no_awg_container'],
    [{config}, 'no_awg_container'], [{}, 'no_awg_container'],
  ];
  for (const [value, reason] of cases) await assert.rejects(api.decodeVpnLink(vpnLink(value)), error => {
    assert.equal(error.reason, reason);
    assert.ok(!String(error).includes(privateKey));
    return true;
  });
});

test('vpn://: любые другие заполнители отвергаются', { timeout: 10000 }, async () => {
  for (const text of [config.replace(privateKey, '$CLIENT_KEY'), withInterface(config, 'DNS = $OTHER_DNS'),
    withInterface(config, 'DNS = $PRIMARY_DNS_SUFFIX'), withInterface(config, '# $OTHER')]) {
    await assert.rejects(api.decodeVpnLink(vpnLink({containers:[vpnContainer(text)]})), error => error.reason === 'config_placeholder');
  }
});

test('vpn://: строгий JSON, дубликаты, глубина и лишние данные', { timeout: 10000 }, async () => {
  const valid = JSON.stringify({containers:[vpnContainer()]});
  const malformed = [
    ['{"containers":[],"containers":[]}', 'json_duplicate'],
    ['{"containers":[],"\\u0063ontainers":[]}', 'json_duplicate'],
    [valid + '{}', 'json'], ['{"x":"\\ud800"}', 'json'], ['{"x":"\\udc00"}', 'json'],
    ['{"x":"a\n"}', 'json'], ['{"x":01}', 'json'], ['{"x":1.}', 'json'], ['{"x":+1}', 'json'],
    ['{"x":NaN}', 'json'], ['{"x":true,}', 'json'], ['{x:1}', 'json'],
    ['{"x":' + '['.repeat(16) + '0' + ']'.repeat(16) + '}', 'json_depth'],
  ];
  for (const [text, reason] of malformed) await assert.rejects(api.decodeVpnLink(vpnLink(null, {text})), error => error.reason === reason);
});

test('vpn://: повреждённые base64, длина, deflate и JSON отклоняются', { timeout: 10000 }, async () => {
  const valid = vpnLink({ containers: [vpnContainer()] });
  const bytes = Buffer.from(valid.slice(6), 'base64url');
  bytes.writeUInt32BE(bytes.readUInt32BE() + 1);
  const checksum = Buffer.from(valid.slice(6), 'base64url'); checksum[checksum.length - 1] ^= 1;
  for (const link of ['vpn://!', 'vpn://A', 'vpn://AAAAAA', 'vpn://' + bytes.toString('base64url'),
    'vpn://' + checksum.toString('base64url'), 'vpn://' + Buffer.from([0, 0, 0, 2, 1, 2, 3]).toString('base64url'),
    vpnLink(null, {compressed:false,text:'[]'}), vpnLink(null, {text:'x'.repeat(262145)}), 'vpn://' + 'A'.repeat(87379)]) {
    await assert.rejects(api.decodeVpnLink(link));
  }
});

test('команды: установка менеджера, peer, затем route, без сетевых объектов в браузере', () => {
  const result = generated(), rows = result.install.split('\n');
  assert.equal(rows.length, 4);
  assert.equal(rows[0], '/tool/fetch url="https://kallyanbl4.github.io/awg3.1-mikrotik-native/install.rsc" dst-path="install.rsc" check-certificate=yes');
  assert.equal(rows[1], '/import install.rsc');
  assert.match(rows[2], /^\$awg peer "awg1:[A-Za-z0-9_-]+"$/);
  assert.equal(rows[3], '$awg route list "vpn_targets"');
  assert.doesNotMatch(result.install, /\/(?:interface|container|ip|routing)\//);
  assert.equal(result.rollback, undefined);
  assert.equal(result.update, undefined);
  assert.doesNotMatch(result.install, new RegExp(privateKey));
  assert.doesNotMatch(result.install, new RegExp(publicKey));
});

test('all и off формируют одну команду маршрута; all предупреждает об IPv6', () => {
  const all = generated({mode:'all', addressList:''});
  assert.equal(all.install.split('\n').at(-1), '$awg route all');
  assert.match(all.warnings.join(' '), /IPv6/);
  const off = generated({mode:'off', addressList:''});
  assert.equal(off.install.split('\n').at(-1), '$awg route off');
  assert.equal(off.warnings.length, 0);
});

test('форма сохраняет дефолтный MTU клиента и требует полный IPv4-профиль', () => {
  assert.match(generated({}, config.replace('192.0.2.5/32', '192.0.2.5/032')).install, /\$awg peer/);
  assert.match(generated({}, config.replace('MTU = 1420\n', '')).warnings.join(' '), /1280.*1240/);
  // Real configs often say /24. The router assigns the address as /32 either way.
  assert.match(generated({}, config.replace('192.0.2.5/32', '192.0.2.5/24')).install, /\$awg peer/);
  for (const text of [
    config.replace('192.0.2.5/32', '192.0.2.5/32, 192.0.2.6/32'),
    config.replace('192.0.2.5/32', '2001:db8::1/128'),
    config.replace('0.0.0.0/0', '203.0.113.1/32'),
    config.replace('192.0.2.5/32', '203.0.113.10/32'),
  ]) assert.throws(() => generated({}, text));
});

test('параметры формы: непустой список, известный режим и только ожидаемые поля', () => {
  for (const overrides of [{addressList:''}, {mode:'direct'}, {addressList:'a'.repeat(65)},
    {prefix:'awgn'}, {disk:'disk1'}, {mode:null}, {addressList:[]}]) {
    assert.throws(() => generated(overrides));
  }
  assert.equal(generated({addressList:'a_b.c:d-1'}).install.split('\n').at(-1), '$awg route list "a_b.c:d-1"');
});

test('имя address-list не позволяет внедрить команды RouterOS', () => {
  for (const payload of ['"; :put PWNED', '; :put PWNED', '$PWNED', '[PWNED]', '\n:put PWNED', '\\', ' ', '\x7f']) {
    for (const mode of ['list','all','off']) {
      assert.throws(() => generated({mode, addressList:'bad' + payload}), error => {
        assert.match(error.message, /[А-Яа-я]/u);
        assert.equal(error.message.includes('PWNED'), false);
        return true;
      });
    }
  }
});

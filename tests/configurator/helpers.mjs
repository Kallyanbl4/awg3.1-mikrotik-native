import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

export const root = fileURLToPath(new URL('../../', import.meta.url));
export const html = readFileSync(new URL('../../docs/index.html', import.meta.url), 'utf8');
export const coreSource = html.match(/<script\s+id="core"[^>]*>([\s\S]*?)<\/script>/)?.[1];

export function loadCore() {
  if (!coreSource) throw new Error('В index.html отсутствует script id="core"');
  const context = vm.createContext({
    TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView,
    DecompressionStream, Blob, Response, ReadableStream, URL, atob, btoa,
  });
  vm.runInContext(coreSource, context, { filename: 'index.html#core', timeout: 10000 });
  return context.Configurator;
}

// Только вымышленные ключи и документальные адреса, без доступа к сети.
export const privateKey = Buffer.alloc(32, 1).toString('base64');
export const publicKey = Buffer.alloc(32, 2).toString('base64');
export const zeroKey = Buffer.alloc(32).toString('base64');
export const config = `[Interface]\nPrivateKey = ${privateKey}\nAddress = 192.0.2.5/32\nMTU = 1420\n[Peer]\nPublicKey = ${publicKey}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n`;
export function withInterface(text, extra) {
  return text.replace('[Peer]', `${extra}\n[Peer]`);
}

export const options = Object.freeze({ mode: 'list', addressList: 'vpn_targets' });

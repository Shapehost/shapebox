import {readFile, writeFile, mkdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';

// npm ci verifies the pinned tarball integrity before this deterministic copy.
const check = process.argv.includes('--check');
const root = new URL('../../internal/httpapi/vendor/', import.meta.url);
const files = [
  ['@xterm/xterm', '6.0.0', 'lib/xterm.js', 'xterm.js'],
  ['@xterm/xterm', '6.0.0', 'css/xterm.css', 'xterm.css'],
  ['@xterm/xterm', '6.0.0', 'LICENSE', 'xterm-LICENSE'],
  ['@xterm/addon-fit', '0.11.0', 'lib/addon-fit.js', 'addon-fit.js'],
  ['@xterm/addon-fit', '0.11.0', 'LICENSE', 'addon-fit-LICENSE'],
];
await mkdir(root, {recursive: true});
const manifest = {};
for (const [pkg, version, source, name] of files) {
  const directory = new URL('node_modules/' + pkg + '/', import.meta.url);
  const metadata = JSON.parse(await readFile(new URL('package.json', directory), 'utf8'));
  if (metadata.version !== version) throw new Error('Unexpected vendor version: ' + pkg);
  let bytes = await readFile(new URL(source, directory));
  // Do not advertise unserved source maps in production assets.
  if (name.endsWith('.js')) bytes = Buffer.from(bytes.toString().replace(/\n?\/\/# sourceMappingURL=[^\r\n]*(?:\r?\n)?$/u, '\n'));
  manifest[name] = {package: pkg, version, source, sha256: createHash('sha256').update(bytes).digest('hex')};
  if (check) {
    if (!(await readFile(new URL(name, root))).equals(bytes)) throw new Error('Vendor drift: ' + name);
  } else await writeFile(new URL(name, root), bytes);
}
const bytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
if (check) {
  if (!(await readFile(new URL('manifest.json', root))).equals(bytes)) throw new Error('Vendor manifest drift');
} else await writeFile(new URL('manifest.json', root), bytes);
console.log(check ? 'Pinned terminal assets verified' : 'Pinned terminal assets generated');

// Unlocks the map. Everything but this page and the open-source map library is
// in map.enc, encrypted with a key made from the password. The password is never
// sent anywhere; the key is kept only until this tab is closed.

const KEEP = 'map-key', $ = (id) => document.getElementById(id);
const problem = (text = '') => { $('problem').textContent = text; };
const file = fetch('map.enc').then((r) => { if (!r.ok) throw new Error(); return r.arrayBuffer(); });
file.catch(() => {}); // reported when it is needed

async function decrypt(bytes, key) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(20, 32) }, key, bytes.slice(32));
  return JSON.parse(await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
}

async function keyFrom(password, bytes) {
  const rounds = new DataView(bytes, 0, 4).getUint32(0), base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes.slice(4, 20), iterations: rounds }, base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
}

/** Runs the unlocked app: each script becomes an in-memory address, and its imports are pointed at those. */
async function open({ page, style, scripts, data }) {
  const made = new Map();
  const address = (path) => {
    if (path.startsWith('vendor/')) return new URL(path, document.baseURI).href;
    if (!made.has(path)) {
      const code = scripts[path].replace(/(from\s+)'(\.[^']+)'/g, (_, from, to) => `${from}'${address(new URL(to, `http://x/${path}`).pathname.slice(1))}'`);
      made.set(path, URL.createObjectURL(new Blob([code], { type: 'text/javascript' })));
    }
    return made.get(path);
  };
  window.mapFiles = data;
  document.head.append(Object.assign(document.createElement('style'), { textContent: style }));
  document.body.innerHTML = page;
  await import(address('js/app.js'));
}

/** Starts the unlocked map. A failure here is ours, not a wrong password, so it says so. */
async function start(map) {
  try { await open(map); } catch (err) {
    console.error('The unlocked map did not start:', err);
    const text = 'The map was unlocked but could not start. Try a recent version of Chrome, Safari or Firefox.';
    if ($('problem')) problem(text); else document.body.textContent = text;
  }
}

$('gate').addEventListener('submit', async (e) => {
  e.preventDefault();
  const button = $('gate').querySelector('button');
  const again = (text) => { problem(text); button.disabled = $('password').readOnly = false; button.textContent = 'Open the map'; $('password').select(); };
  button.disabled = $('password').readOnly = true; button.textContent = 'Opening…'; problem();
  let bytes, key, map;
  try { bytes = await file; } catch { return again('The map could not be loaded. Check your connection and reload.'); }
  try { key = await keyFrom($('password').value.trim(), bytes); map = await decrypt(bytes, key); }
  catch (err) {
    if (err.name !== 'OperationError') console.error('Could not unlock:', err);
    return again(err.name === 'OperationError' ? 'That password does not match. Check capitals and spelling.' : 'This browser could not unlock the map. Try a recent version of Chrome, Safari or Firefox.');
  }
  try { sessionStorage.setItem(KEEP, JSON.stringify(await crypto.subtle.exportKey('jwk', key))); } catch { /* it will ask again after a reload */ }
  await start(map);
});

// Reloading the tab does not ask again.
const kept = sessionStorage.getItem(KEEP);
if (kept) {
  let map = null;
  try { map = await decrypt(await file, await crypto.subtle.importKey('jwk', JSON.parse(kept), 'AES-GCM', false, ['decrypt'])); }
  catch { sessionStorage.removeItem(KEEP); } // the password was changed
  if (map) await start(map);
}

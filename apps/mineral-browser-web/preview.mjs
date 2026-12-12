import { siteDocument } from '../../sanitize.js';

const raster = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif']);

function localPath(source, currentPath) {
  if (!source || /^[\w+.-]+:|^\/\/|\\/.test(source)) return null;
  try {
    const url = new URL(source, `https://site.invalid/${currentPath.split('/').map(encodeURIComponent).join('/')}`);
    if (url.origin !== 'https://site.invalid' || url.search) return null;
    return decodeURIComponent(url.pathname.slice(1));
  } catch {
    return null;
  }
}

export async function renderPage({ record, file, html, readAsset }) {
  const source = document.createElement('template');
  source.innerHTML = html;
  const files = new Map(record.manifest.files.map((entry) => [entry.path, entry]));
  const links = new Map();
  for (const anchor of source.content.querySelectorAll('a[href]')) {
    const path = localPath(anchor.getAttribute('href'), file.path);
    if (path !== file.path && files.get(path)?.mimeType.split(';')[0] === 'text/html') {
      links.set(path, (anchor.textContent.trim() || path).slice(0, 100));
    }
  }
  let remaining = 3 * 1024 * 1024;
  let count = 0;
  for (const img of source.content.querySelectorAll('img[src]')) {
    const sourceValue = img.getAttribute('src');
    if (sourceValue.startsWith('data:')) continue;
    const asset = files.get(localPath(sourceValue, file.path));
    img.removeAttribute('src');
    if (!asset || !raster.has(asset.mimeType) || asset.size > remaining || count >= 16) continue;
    remaining -= asset.size;
    count += 1;
    const bytes = await readAsset(asset, remaining + asset.size);
    const parts = [];
    for (let offset = 0; offset < bytes.length; offset += 4096) {
      parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 4096)));
    }
    img.setAttribute('src', `data:${asset.mimeType};base64,${btoa(parts.join(''))}`);
  }
  return { document: siteDocument(source.innerHTML), links };
}

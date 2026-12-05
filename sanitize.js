const allowed = new Set([
  'article', 'aside', 'b', 'blockquote', 'br', 'caption', 'code', 'dd', 'div', 'dl', 'dt', 'em',
  'figcaption', 'figure', 'footer', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr',
  'i', 'img', 'kbd', 'li', 'main', 'mark', 'ol', 'p', 'pre', 's', 'samp', 'section', 'small',
  'span', 'strong', 'sub', 'sup', 'table', 'tbody', 'td', 'th', 'thead', 'tfoot', 'tr',
  'time', 'u', 'ul',
]);
const discard = new Set([
  'base', 'embed', 'form', 'frame', 'frameset', 'head', 'iframe', 'input', 'link', 'meta',
  'noscript', 'object', 'script', 'style', 'template', 'textarea', 'title',
]);
const htmlNamespace = 'http://www.w3.org/1999/xhtml';
const rasterSource = /^data:image\/(?:png|jpeg|gif|webp|avif);base64,[A-Za-z0-9+/]+={0,2}$/i;
const maxDepth = 80;
const maxNodes = 16000;

function copyNode(source, target, depth, budget) {
  budget.count += 1;
  if (depth > maxDepth || budget.count > maxNodes) {
    throw new Error('この HTML は表示できる構造の上限を超えています。');
  }
  if (source.nodeType === Node.TEXT_NODE) {
    target.append(document.createTextNode(source.data));
    return;
  }
  if (source.nodeType !== Node.ELEMENT_NODE || source.namespaceURI !== htmlNamespace) return;
  const tag = source.localName;
  if (discard.has(tag)) return;
  let childTarget = target;
  if (allowed.has(tag)) {
    const element = document.createElement(tag);
    if (tag === 'img') {
      const src = source.getAttribute('src') || '';
      if (!rasterSource.test(src)) return;
      element.setAttribute('src', src);
      element.setAttribute('alt', source.getAttribute('alt') || '');
    }
    for (const name of ['lang', 'dir']) {
      if (!source.hasAttribute(name)) continue;
      element.setAttribute(name, source.getAttribute(name));
    }
    target.append(element);
    childTarget = element;
  }
  for (const node of source.childNodes) copyNode(node, childTarget, depth + 1, budget);
}

export function siteDocument(html) {
  const source = document.createElement('template');
  source.innerHTML = html;
  const content = document.createElement('div');
  const budget = { count: 0 };
  for (const child of source.content.childNodes) copyNode(child, content, 0, budget);
  return `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<style>
body{margin:0 auto;padding:clamp(1.1rem,4vw,3rem);max-width:70ch;line-height:1.7;font-family:system-ui,sans-serif;color:#221d30;overflow-wrap:anywhere}
img{max-width:100%;height:auto} pre{background:#f4f2f7;padding:1rem;overflow:auto}
table{border-collapse:collapse} th,td{border:1px solid #e1dde9;padding:.4rem .6rem}
</style>
</head>
<body>${content.innerHTML}</body>
</html>`;
}

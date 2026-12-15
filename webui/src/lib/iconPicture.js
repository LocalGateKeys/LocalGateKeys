// An item's custom icon picture: read in the page, scaled to fit a 96x96 transparent PNG. Python checks the PNG
// again before saving it; nothing leaves the device.

export const ICON_SIZE = 96;
export const MAX_ICON_BYTES = 5 * 1024 * 1024;
const PREFIX = 'data:image/png;base64,';

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('decode'));
    img.src = url;
  });
}

/** { dataUrl, data } for a picked file (data: base64 PNG without the data: prefix), or { error: true }. */
export async function iconFromFile(file) {
  if (!file || !String(file.type || '').startsWith('image/') || file.size > MAX_ICON_BYTES) return { error: true };
  let url = null;
  try {
    url = URL.createObjectURL(file);
    const img = await loadImage(url);
    const w = img.naturalWidth || img.width;
    const h = img.naturalHeight || img.height;
    if (!w || !h) return { error: true };
    const canvas = document.createElement('canvas');
    canvas.width = ICON_SIZE;
    canvas.height = ICON_SIZE;
    const ctx = canvas.getContext('2d');
    if (!ctx) return { error: true };
    const scale = Math.min(ICON_SIZE / w, ICON_SIZE / h);
    const dw = w * scale;
    const dh = h * scale;
    ctx.clearRect(0, 0, ICON_SIZE, ICON_SIZE);
    ctx.drawImage(img, (ICON_SIZE - dw) / 2, (ICON_SIZE - dh) / 2, dw, dh);
    const dataUrl = canvas.toDataURL('image/png');
    if (!dataUrl.startsWith(PREFIX)) return { error: true };
    return { dataUrl, data: dataUrl.slice(PREFIX.length) };
  } catch {
    return { error: true };
  } finally {
    if (url) URL.revokeObjectURL(url);
  }
}

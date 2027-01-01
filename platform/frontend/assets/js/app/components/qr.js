import { raw } from "../../lib/dom.js";
import qrcode from "../../vendor/qrcode.js";

/** QR code as an SVG (no inline styles, so it works under the strict CSP). */
export function qrSvg(text, size = 196) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const quiet = 4;
  const total = n + quiet * 2;
  let path = "";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (qr.isDark(r, c)) path += `M${c + quiet} ${r + quiet}h1v1h-1z`;
    }
  }
  return raw(`<svg class="qr" viewBox="0 0 ${total} ${total}" width="${size}" height="${size}" role="img" aria-label="QR code for the authenticator app" shape-rendering="crispEdges"><rect width="${total}" height="${total}" class="qr-bg"/><path d="${path}" class="qr-fg"/></svg>`);
}

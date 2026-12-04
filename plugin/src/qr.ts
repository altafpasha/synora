import { createQrMatrix } from "./pairing";

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Render a QR code into a target element using safe SVG DOM calls (no innerHTML).
 */
export function renderQrCodeSvg(container: HTMLElement, payload: string, sizePx = 220): SVGSVGElement {
  container.empty();
  const matrix = createQrMatrix(payload);
  const dimension = matrix.length;

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${dimension} ${dimension}`);
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Synora device pairing QR code");
  svg.classList.add("synora-qr-svg");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", String(dimension));
  bg.setAttribute("height", String(dimension));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  const paths: string[] = [];
  for (let y = 0; y < dimension; y += 1) {
    const row = matrix[y];
    for (let x = 0; x < row.length; x += 1) {
      if (row[x]) {
        paths.push(`M${x},${y}h1v1h-1z`);
      }
    }
  }

  const fg = document.createElementNS(SVG_NS, "path");
  fg.setAttribute("d", paths.join(""));
  fg.setAttribute("fill", "#111827");
  svg.appendChild(fg);

  container.appendChild(svg);
  return svg;
}

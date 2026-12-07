import { createQrMatrix } from "./pairing";

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Build a crisp, high-contrast SVG element (pure white background, pure black square modules,
 * 4-module quiet zone, zero rounded corners/shadows/gradients) for reliable camera scanning.
 */
export function buildQrSvgElement(payload: string, sizePx = 248): SVGSVGElement {
  const matrix = createQrMatrix(payload);
  const dimension = matrix.length;

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${dimension} ${dimension}`);
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Synora device pairing QR code");
  svg.classList.add("synora-qr-svg");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("x", "0");
  bg.setAttribute("y", "0");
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
  fg.setAttribute("fill", "#000000");
  svg.appendChild(fg);

  return svg;
}

/**
 * Render a QR code into a target element using safe SVG DOM calls (no innerHTML).
 */
export function renderQrCodeSvg(container: HTMLElement, payload: string, sizePx = 248): SVGSVGElement {
  container.empty();
  const svg = buildQrSvgElement(payload, sizePx);
  container.appendChild(svg);
  return svg;
}

/**
 * Render a crisp integer-scaled PNG Blob of the QR code (pure #ffffff background and #000000 modules).
 */
export async function renderQrCodeToPngBlob(payload: string, minSizePx = 512): Promise<Blob | null> {
  if (typeof document === "undefined") return null;
  const matrix = createQrMatrix(payload);
  const dimension = matrix.length;
  const modulePx = Math.max(8, Math.ceil(minSizePx / dimension));
  const canvasSize = dimension * modulePx;

  const canvas = document.createElement("canvas");
  canvas.width = canvasSize;
  canvas.height = canvasSize;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;

  ctx.imageSmoothingEnabled = false;
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, canvasSize, canvasSize);

  ctx.fillStyle = "#000000";
  for (let y = 0; y < dimension; y += 1) {
    const row = matrix[y];
    for (let x = 0; x < row.length; x += 1) {
      if (row[x]) {
        ctx.fillRect(x * modulePx, y * modulePx, modulePx, modulePx);
      }
    }
  }

  return new Promise<Blob | null>((resolve) => {
    if (typeof canvas.toBlob !== "function") {
      resolve(null);
      return;
    }
    canvas.toBlob((blob) => resolve(blob), "image/png");
  });
}

/**
 * Trigger a browser/Obsidian file download for the QR code (PNG preferred, SVG fallback).
 */
export async function downloadQrCodeImage(
  payload: string,
  baseFilename = "synora-pairing-qr",
): Promise<"png" | "svg" | "unsupported"> {
  if (typeof document === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
    return "unsupported";
  }

  const pngBlob = await renderQrCodeToPngBlob(payload, 512);
  if (pngBlob) {
    triggerBlobDownload(pngBlob, `${baseFilename}.png`);
    return "png";
  }

  if (typeof XMLSerializer !== "undefined") {
    const svg = buildQrSvgElement(payload, 512);
    const serialized = new XMLSerializer().serializeToString(svg);
    const svgBlob = new Blob([serialized], { type: "image/svg+xml;charset=utf-8" });
    triggerBlobDownload(svgBlob, `${baseFilename}.svg`);
    return "svg";
  }

  return "unsupported";
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body?.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

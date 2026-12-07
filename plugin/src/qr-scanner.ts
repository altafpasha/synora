import jsQR from "jsqr";

const MAX_IMAGE_SCAN_DIMENSION = 1600;
const MAX_VIDEO_SCAN_DIMENSION = 800;

/**
 * Decode a QR payload from raw RGBA pixel data (supports both dark-on-light and light-on-dark QR codes).
 */
export function decodeQrFromRgba(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): string | null {
  const result = jsQR(data, width, height, { inversionAttempts: "attemptBoth" });
  return result?.data?.trim() || null;
}

/**
 * Stretch luminance contrast in-place on a copy of RGBA bytes to aid scanning
 * photos of backlit laptop/monitor screens.
 */
export function boostContrastRgba(data: Uint8ClampedArray): Uint8ClampedArray {
  const out = new Uint8ClampedArray(data.length);
  let minLum = 255;
  let maxLum = 0;
  for (let i = 0; i < data.length; i += 4) {
    const lum = Math.round(0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2]);
    if (lum < minLum) minLum = lum;
    if (lum > maxLum) maxLum = lum;
  }
  const range = Math.max(1, maxLum - minLum);
  for (let i = 0; i < data.length; i += 4) {
    const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
    const norm = Math.min(255, Math.max(0, Math.round(((lum - minLum) * 255) / range)));
    out[i] = norm;
    out[i + 1] = norm;
    out[i + 2] = norm;
    out[i + 3] = 255;
  }
  return out;
}

function tryDecodeRegion(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
): string | null {
  if (w < 16 || h < 16) return null;
  const imageData = ctx.getImageData(x, y, w, h);
  const direct = decodeQrFromRgba(imageData.data, w, h);
  if (direct) return direct;
  return decodeQrFromRgba(boostContrastRgba(imageData.data), w, h);
}

/**
 * Decode a QR code from a live video frame, downscaling large mobile camera feeds
 * to keep Android/iOS WebView decoding fast and responsive.
 */
export function decodeQrFromVideoFrame(
  video: HTMLVideoElement,
  canvas: HTMLCanvasElement,
): string | null {
  const vw = video.videoWidth;
  const vh = video.videoHeight;
  if (!vw || !vh) return null;

  const scale = Math.min(1, MAX_VIDEO_SCAN_DIMENSION / Math.max(vw, vh));
  const width = Math.max(1, Math.round(vw * scale));
  const height = Math.max(1, Math.round(vh * scale));

  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;

  ctx.drawImage(video, 0, 0, width, height);
  const frame = ctx.getImageData(0, 0, width, height);
  return decodeQrFromRgba(frame.data, width, height);
}

/**
 * Decode a QR code from a user-selected image file, screenshot, or mobile camera capture.
 * Uses multi-pass center cropping and contrast normalization for photos of screens.
 */
export async function decodeQrFromImageFile(file: File): Promise<string | null> {
  const img = await loadImageFromFile(file);
  const scale = Math.min(1, MAX_IMAGE_SCAN_DIMENSION / Math.max(img.width, img.height, 1));
  const width = Math.max(1, Math.round(img.width * scale));
  const height = Math.max(1, Math.round(img.height * scale));

  const canvas = createEl("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return null;

  ctx.drawImage(img, 0, 0, width, height);

  // Pass 1: Full image (direct + contrast-normalized)
  const full = tryDecodeRegion(ctx, 0, 0, width, height);
  if (full) return full;

  // Pass 2: Center 65% crop (handles camera photos where QR is surrounded by desk/UI)
  const cropW = Math.round(width * 0.65);
  const cropH = Math.round(height * 0.65);
  const cropX = Math.round((width - cropW) / 2);
  const cropY = Math.round((height - cropH) / 2);
  return tryDecodeRegion(ctx, cropX, cropY, cropW, cropH);
}

async function loadImageFromFile(file: File): Promise<HTMLImageElement> {
  if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
    const objectUrl = URL.createObjectURL(file);
    try {
      return await loadImage(objectUrl);
    } catch {
      // Fallback to FileReader data URL for Android content:// URIs if object URL fails.
    } finally {
      URL.revokeObjectURL(objectUrl);
    }
  }
  const dataUrl = await readFileAsDataUrl(file);
  return loadImage(dataUrl);
}

function readFileAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        resolve(reader.result);
      } else {
        reject(new Error("Could not read image file."));
      }
    };
    reader.onerror = () => reject(new Error("Could not read image file."));
    reader.readAsDataURL(file);
  });
}

function loadImage(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("Could not load image file."));
    img.src = src;
  });
}

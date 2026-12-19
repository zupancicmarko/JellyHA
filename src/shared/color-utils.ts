const dominantColorCache = new Map<string, string>();
const MAX_COLOR_CACHE_SIZE = 100;

function cacheColor(key: string, color: string): void {
  if (dominantColorCache.size >= MAX_COLOR_CACHE_SIZE) {
    const firstKey = dominantColorCache.keys().next().value;
    if (firstKey) dominantColorCache.delete(firstKey);
  }
  dominantColorCache.set(key, color);
}

function sampleImageColor(img: HTMLImageElement, fallback: string): string | null {
  if (typeof document === 'undefined') return null;
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 50;
    canvas.height = 50;
    const ctx = canvas.getContext('2d');
    if (!ctx) return fallback;
    ctx.drawImage(img, 0, 0, 50, 50);
    const data = ctx.getImageData(0, 0, 50, 50).data;

    let bestR = 0, bestG = 0, bestB = 0;
    let bestSaturation = 0;

    for (let i = 0; i < data.length; i += 16) {
      const r = data[i], g = data[i + 1], b = data[i + 2];
      const max = Math.max(r, g, b), min = Math.min(r, g, b);
      const saturation = max === 0 ? 0 : (max - min) / max;
      const brightness = max / 255;

      if (saturation > bestSaturation && brightness > 0.15 && brightness < 0.95) {
        bestSaturation = saturation;
        bestR = r; bestG = g; bestB = b;
      }
    }

    let color = fallback;
    if (bestSaturation > 0.1) {
      const rn = bestR / 255, gn = bestG / 255, bn = bestB / 255;
      const max = Math.max(rn, gn, bn), min = Math.min(rn, gn, bn);
      let h = 0;
      const l = (max + min) / 2;
      const d = max - min;
      const s = d === 0 ? 0 : d / (1 - Math.abs(2 * l - 1));

      if (d !== 0) {
        if (max === rn) h = ((gn - bn) / d + (gn < bn ? 6 : 0)) * 60;
        else if (max === gn) h = ((bn - rn) / d + 2) * 60;
        else h = ((rn - gn) / d + 4) * 60;
      }

      const boostedL = Math.max(l * 100, 70);
      const boostedS = Math.max(s * 100, 60);
      color = `hsl(${Math.round(h)}, ${Math.round(boostedS)}%, ${Math.round(boostedL)}%)`;
    }

    return color;
  } catch {
    return null;
  }
}

/**
 * Synchronously extract a dominant accent color from an already-loaded <img> element.
 * Avoids any extra network request or hover color flash when the poster is already rendered.
 */
export function extractDominantColorFromElement(
  img: HTMLImageElement | null,
  cacheKey: string,
  fallback = 'var(--primary-color)'
): string | null {
  if (!cacheKey) return null;
  const cached = dominantColorCache.get(cacheKey);
  if (cached) return cached;

  if (!img || !img.complete || !img.naturalWidth) return null;
  const sampled = sampleImageColor(img, fallback);
  if (sampled) {
    cacheColor(cacheKey, sampled);
  }
  return sampled;
}

/**
 * Extract a vibrant, dark-background-friendly dominant accent color from a poster image URL.
 * Returns the cached color synchronously if already computed, otherwise computes asynchronously
 * and invokes `onColor`.
 */
export function extractDominantColor(
  imgUrl: string,
  onColor: (color: string) => void,
  fallback = 'var(--primary-color)'
): string | null {
  if (!imgUrl) return null;

  const cached = dominantColorCache.get(imgUrl);
  if (cached) {
    return cached;
  }

  if (typeof Image === 'undefined' || typeof document === 'undefined') {
    return null;
  }

  const img = new Image();
  img.crossOrigin = 'anonymous';
  img.onload = () => {
    const color = sampleImageColor(img, fallback) ?? fallback;
    cacheColor(imgUrl, color);
    onColor(color);
  };
  img.onerror = () => {
    onColor(fallback);
  };
  img.src = imgUrl;
  return null;
}

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(String(key)) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(String(key));
    },
    setItem(key: string, value: string) {
      store.set(String(key), String(value));
    },
  };
}

// Node 26 defines an uninitialized globalThis.localStorage getter unless --localstorage-file is set,
// which prevents Vitest's DOM environment from populating globalThis.localStorage.
Object.defineProperty(globalThis, 'localStorage', {
  value: createMemoryStorage(),
  configurable: true,
  writable: true,
});

Object.defineProperty(globalThis, 'sessionStorage', {
  value: createMemoryStorage(),
  configurable: true,
  writable: true,
});

if (typeof globalThis.ResizeObserver === 'undefined') {
  class JsdomResizeObserver {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  Object.defineProperty(globalThis, 'ResizeObserver', {
    value: JsdomResizeObserver,
    configurable: true,
    writable: true,
  });
  if (typeof window !== 'undefined') {
    Object.defineProperty(window, 'ResizeObserver', {
      value: JsdomResizeObserver,
      configurable: true,
      writable: true,
    });
  }
}

if (typeof window !== 'undefined' && typeof window.matchMedia !== 'function') {
  Object.defineProperty(window, 'matchMedia', {
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
    configurable: true,
    writable: true,
  });
}

if (
  typeof HTMLCanvasElement !== 'undefined' &&
  typeof navigator !== 'undefined' &&
  navigator.userAgent.includes('jsdom') &&
  !('__k8sCanvasShim' in HTMLCanvasElement.prototype)
) {
  Object.defineProperty(HTMLCanvasElement.prototype, '__k8sCanvasShim', {
    value: true,
    configurable: true,
  });
  Object.defineProperty(HTMLCanvasElement.prototype, 'getContext', {
    value(this: HTMLCanvasElement, contextId: string) {
      if (contextId !== '2d') return null;
      return {
        canvas: this,
        fillStyle: '',
        strokeStyle: '',
        font: '12px monospace',
        textBaseline: 'alphabetic',
        globalCompositeOperation: 'source-over',
        lineWidth: 1,
        save() {},
        restore() {},
        scale() {},
        translate() {},
        setTransform() {},
        resetTransform() {},
        beginPath() {},
        closePath() {},
        rect() {},
        clip() {},
        moveTo() {},
        lineTo() {},
        bezierCurveTo() {},
        arc() {},
        fill() {},
        stroke() {},
        setLineDash() {},
        fillRect() {},
        clearRect() {},
        strokeRect() {},
        fillText() {},
        strokeText() {},
        drawImage() {},
        putImageData() {},
        measureText(text: string) {
          return {
            width: (text?.length ?? 1) * 8,
            actualBoundingBoxAscent: 10,
            actualBoundingBoxDescent: 3,
          };
        },
        getImageData(_x: number, _y: number, width = 1, height = 1) {
          const w = Math.max(1, Math.floor(width));
          const h = Math.max(1, Math.floor(height));
          return {
            width: w,
            height: h,
            data: new Uint8ClampedArray(w * h * 4),
          };
        },
        createImageData(width = 1, height = 1) {
          const w = Math.max(1, Math.floor(width));
          const h = Math.max(1, Math.floor(height));
          return {
            width: w,
            height: h,
            data: new Uint8ClampedArray(w * h * 4),
          };
        },
        createLinearGradient() {
          return { addColorStop() {} };
        },
        createPattern() {
          return {};
        },
      } as unknown as CanvasRenderingContext2D;
    },
    configurable: true,
    writable: true,
  });
}

if (typeof Element !== 'undefined' && typeof Element.prototype.scrollIntoView !== 'function') {
  Element.prototype.scrollIntoView = () => {};
}

import { registerOfflineIcons } from './icons';

registerOfflineIcons();

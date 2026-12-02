import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterAll, afterEach, beforeAll, vi } from 'vitest';
import { server } from './msw-server';

configure({ asyncUtilTimeout: 5000 });

// Chart.js renders onto a <canvas>, which jsdom does not implement. Stub react-chartjs-2 so
// the timeline chart mounts without a 2d context; real rendering is covered by Playwright.
vi.mock('react-chartjs-2', () => ({
  Line: () => null,
}));

beforeAll(() => server.listen({ onUnhandledRequest: 'error' }));
afterEach(() => {
  server.resetHandlers();
  cleanup();
});
afterAll(() => server.close());

// jsdom shims for layout/measurement APIs jsdom lacks (used by Radix Themes + Chart.js).
const { getComputedStyle } = window;
window.getComputedStyle = (elt) => getComputedStyle(elt);
window.HTMLElement.prototype.scrollIntoView = () => {};
// Radix Select drives its trigger via pointer capture, which jsdom doesn't implement.
window.HTMLElement.prototype.hasPointerCapture = () => false;
window.HTMLElement.prototype.releasePointerCapture = () => {};

// jsdom's Blob/File lack .text() (present in all supported browsers); used for YAML uploads.
if (!Blob.prototype.text) {
  Blob.prototype.text = function (this: Blob) {
    return new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result as string);
      reader.onerror = () => reject(reader.error ?? new Error('Unable to read blob'));
      reader.readAsText(this);
    });
  };
}

Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});

class ResizeObserverShim {
  observe() {}
  unobserve() {}
  disconnect() {}
}
window.ResizeObserver = window.ResizeObserver ?? ResizeObserverShim;

// jsdom has no object URLs; apiDownload needs these to hand blobs to the browser.
window.URL.createObjectURL = window.URL.createObjectURL ?? (() => 'blob:jsdom-stub');
window.URL.revokeObjectURL = window.URL.revokeObjectURL ?? (() => {});

// apiDownload triggers a download via a real <a> click. jsdom doesn't implement navigation
// and logs it asynchronously, which can bleed into a later test under CI timing (flaky
// failures unrelated to the test actually running). Downloads aren't exercised by these
// tests, so suppress the navigation attempt.
window.HTMLAnchorElement.prototype.click = () => {};

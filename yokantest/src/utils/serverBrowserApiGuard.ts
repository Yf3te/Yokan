if (typeof window === "undefined") {
  const maybeStorage = (globalThis as any).localStorage;

  if (maybeStorage && typeof maybeStorage.getItem !== "function") {
    try {
      delete (globalThis as any).localStorage;
    } catch {
      Object.defineProperty(globalThis, "localStorage", {
        configurable: true,
        value: undefined,
        writable: true,
      });
    }
  }
}

export {};

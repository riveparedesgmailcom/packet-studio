export interface PlaybackClock {
  getTime(): number;
  setTime(time: number): void;
  subscribe(listener: () => void): () => void;
}

/** One playback clock. Listeners run on seek and on each animation frame. React state is not required. */
export function createClock(initial = 0): PlaybackClock {
  let time = initial;
  const listeners = new Set<() => void>();
  return {
    getTime: () => time,
    setTime(next: number) {
      if (Object.is(next, time)) return;
      time = next;
      for (const listener of listeners) listener();
    },
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

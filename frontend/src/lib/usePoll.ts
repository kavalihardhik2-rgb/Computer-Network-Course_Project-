import {useCallback, useEffect, useRef, useState} from 'react';
import {api} from './api';

/** GET `path` now and every `ms` milliseconds. `reload()` fetches at once. */
export function usePoll<T>(path: string | null, ms = 2000) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);

  const reload = useCallback(async () => {
    if (!path) return;
    try {
      const d = await api<T>('GET', path);
      if (alive.current) {
        setData(d);
        setError(null);
      }
    } catch (e) {
      if (alive.current) setError((e as Error).message);
    }
  }, [path]);

  useEffect(() => {
    alive.current = true;
    reload();
    const t = window.setInterval(reload, ms);
    return () => {
      alive.current = false;
      window.clearInterval(t);
    };
  }, [reload, ms]);

  return {data, error, reload};
}

// A minimal client-side router: the path lives in history, links push to it.
import {forwardRef, useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent} from 'react';

const listeners = new Set<() => void>();
window.addEventListener('popstate', () => listeners.forEach(l => l()));

export function navigate(path: string, replace = false) {
  if (path === window.location.pathname) return;
  if (replace) history.replaceState(null, '', path);
  else history.pushState(null, '', path);
  listeners.forEach(l => l());
  window.scrollTo(0, 0);
}

export function usePath(): string {
  return useSyncExternalStore(
    cb => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => window.location.pathname,
  );
}

/** Passed to Astryx's LinkProvider so every Link, Button href and nav item routes in-app. */
export const RouterLink = forwardRef<HTMLAnchorElement, AnchorHTMLAttributes<HTMLAnchorElement>>(
  function RouterLink({href, onClick, target, ...rest}, ref) {
    const handle = (e: MouseEvent<HTMLAnchorElement>) => {
      onClick?.(e);
      const internal = href?.startsWith('/') && !href.startsWith('//');
      if (e.defaultPrevented || !internal || target === '_blank' || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
      e.preventDefault();
      navigate(href!);
    };
    return <a ref={ref} href={href} target={target} onClick={handle} {...rest} />;
  },
);

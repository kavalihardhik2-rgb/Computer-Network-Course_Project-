import {StrictMode, useState} from 'react';
import {createRoot} from 'react-dom/client';
import '@astryxdesign/core/reset.css';
import '@astryxdesign/core/astryx.css';
import {Theme} from '@astryxdesign/core/theme';
import {LinkProvider} from '@astryxdesign/core/Link';
import {themes, defaultThemeSlug} from './astryx-themes';
import {RouterLink} from './lib/router';
import {SessionProvider} from './lib/session';
import {App} from './App';

export type ColorMode = 'light' | 'dark';

function initialMode(): ColorMode {
  try {
    const saved = localStorage.getItem('color-mode');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // storage unavailable
  }
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function Root() {
  const [mode, setMode] = useState<ColorMode>(initialMode);
  const toggleMode = () =>
    setMode(m => {
      const next = m === 'light' ? 'dark' : 'light';
      try {
        localStorage.setItem('color-mode', next);
      } catch {
        // not saved; the choice lasts for this page only
      }
      return next;
    });
  return (
    <Theme theme={themes[defaultThemeSlug]} mode={mode}>
      <LinkProvider component={RouterLink}>
        <SessionProvider>
          <App mode={mode} onToggleMode={toggleMode} />
        </SessionProvider>
      </LinkProvider>
    </Theme>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);

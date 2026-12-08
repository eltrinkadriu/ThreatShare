import { useCallback, useState } from 'react';

const THEME_KEY = 'threatshare.theme';
export type Theme = 'light' | 'dark';

function current(): Theme {
  return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
}

/** Light/dark toggle. index.html applies the saved theme before first paint. */
export function useTheme() {
  const [theme, setThemeState] = useState<Theme>(current);
  const setTheme = useCallback((t: Theme) => {
    document.documentElement.classList.toggle('dark', t === 'dark');
    try {
      localStorage.setItem(THEME_KEY, t);
    } catch {
      /* storage unavailable: theme still applies for this session */
    }
    setThemeState(t);
  }, []);
  const toggle = useCallback(() => setTheme(current() === 'dark' ? 'light' : 'dark'), [setTheme]);
  return { theme, setTheme, toggle };
}

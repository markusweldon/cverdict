import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import './styles/fonts.css';
import './styles/tokens.css';
import './styles/base.css';
import './styles/components.css';
import './styles/pages.css';
import { inject } from '@vercel/analytics';
import { render } from 'preact';
import { App } from './app';

render(<App />, document.getElementById('app')!);

// Vercel Web Analytics: cookieless page views, served from this origin (fits the CSP).
inject();

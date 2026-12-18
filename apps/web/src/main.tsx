import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { installSpringVars } from './lib/springs';
import 'streamdown/styles.css';
import './styles/tokens.css';
import './styles/app.css';
import './styles/streamdown.css';
import './styles/studio.css';
import './styles/datasets.css';
import './styles/guardiao.css';
import './styles/galton.css';
import './styles/boletim.css';
import './styles/city.css';
import './styles/rfc0007.css';
import './styles/diagnostics.css';
import './styles/supervision.css';
import './styles/cards.css';

// Unfold's springs, published as CSS custom properties before the first paint.
installSpringVars();

const root = document.getElementById('root');
if (!root) throw new Error('index.html is missing #root');

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

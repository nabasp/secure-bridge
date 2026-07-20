import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { detectNativeHost } from '@secure-bridge/web'
import { App } from './App'
import { installMockHost, type MockHostController } from './mock-host'
import './styles.css'

async function boot(): Promise<void> {
  // If no native host answers quickly, fall back to the in-page mock host
  // (DEMO ONLY) so the demo works in a plain browser instead of hanging.
  const hasNativeHost = await detectNativeHost(800)
  let mock: MockHostController = { active: false, mode: 1 }
  if (!hasNativeHost) mock = installMockHost()

  const container = document.getElementById('root')
  if (container === null) throw new Error('missing #root')
  createRoot(container).render(
    <StrictMode>
      <App mock={mock} />
    </StrictMode>,
  )
}

void boot()

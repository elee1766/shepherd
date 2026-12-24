import { QueryClientProvider } from '@tanstack/react-query'
import { getDefaultStore, Provider as JotaiProvider } from 'jotai'
import React from 'react'
import ReactDOM from 'react-dom/client'
import { Router } from 'wouter'
import App from './App'
import './index.css'
import { queryClient } from './state/queries'
import { useJotaiLocation, useJotaiSearch } from './state/router'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <JotaiProvider store={getDefaultStore()}>
      <QueryClientProvider client={queryClient}>
        <Router hook={useJotaiLocation} searchHook={useJotaiSearch}>
          <App />
        </Router>
      </QueryClientProvider>
    </JotaiProvider>
  </React.StrictMode>,
)

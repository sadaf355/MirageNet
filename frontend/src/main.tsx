import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './app/App'
import { LoginGate } from './features/auth/LoginGate'
import { installFetchAuth } from './services/auth'
import './styles/global.css'

installFetchAuth()

createRoot(document.getElementById('root')!).render(
  <React.StrictMode><LoginGate><App /></LoginGate></React.StrictMode>,
)

'use client'

import { useEffect, useState } from 'react'

export interface HeroHorizonProps {
  lightSrc: string
  darkSrc: string
}

function readTheme(): 'light' | 'dark' | null {
  if (typeof document === 'undefined') return null
  const explicit = document.documentElement.getAttribute('data-vocs-theme')
  if (explicit === 'dark' || explicit === 'light') return explicit
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
    return 'dark'
  }
  return 'light'
}

/**
 * Renders the light or dark concentric stipple horizon in sync with both OS color scheme and
 * Vocs' client theme toggle, without referencing runtime-only `[data-vocs-theme]` in `_root.css`.
 */
export function HeroHorizon({ lightSrc, darkSrc }: HeroHorizonProps) {
  const [scheme, setScheme] = useState<'light' | 'dark' | null>(null)

  useEffect(() => {
    const sync = () => setScheme(readTheme())
    sync()
    const observer = new MutationObserver(sync)
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-vocs-theme'],
    })
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    mq.addEventListener('change', sync)
    return () => {
      observer.disconnect()
      mq.removeEventListener('change', sync)
    }
  }, [])

  const modifier =
    scheme === 'dark'
      ? ' hpm-horizon-dark-active'
      : scheme === 'light'
        ? ' hpm-horizon-light-active'
        : ''

  return (
    <div className={`hpm-hero-horizon-wrap${modifier}`} aria-hidden="true">
      <img
        src={lightSrc}
        alt=""
        aria-hidden="true"
        className="hpm-hero-horizon hpm-hero-horizon-light"
      />
      <img
        src={darkSrc}
        alt=""
        aria-hidden="true"
        className="hpm-hero-horizon hpm-hero-horizon-dark"
      />
    </div>
  )
}

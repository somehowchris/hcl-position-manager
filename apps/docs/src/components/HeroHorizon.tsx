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
  const colorScheme = document.documentElement.style.colorScheme
  if (colorScheme === 'dark' || colorScheme === 'light') return colorScheme
  if (document.documentElement.classList.contains('dark')) return 'dark'
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
    return 'dark'
  }
  return 'light'
}

/**
 * Renders only the active light or dark concentric stipple horizon so the browser never
 * downloads both ~240 KB WebP assets eagerly on initial load. Before hydration, a `<picture>`
 * selects via `prefers-color-scheme`; after mount, Vocs' `[data-vocs-theme]` / `colorScheme`
 * toggle drives the single active `<img>` directly without referencing `[data-vocs-theme]`
 * in `_root.css`.
 */
export function HeroHorizon({ lightSrc, darkSrc }: HeroHorizonProps) {
  const [scheme, setScheme] = useState<'light' | 'dark' | null>(null)

  useEffect(() => {
    const sync = () => setScheme(readTheme())
    sync()
    const observer = new MutationObserver(sync)
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-vocs-theme', 'style', 'class'],
    })
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    mq.addEventListener('change', sync)
    return () => {
      observer.disconnect()
      mq.removeEventListener('change', sync)
    }
  }, [])

  if (scheme === null) {
    return (
      <div className="hpm-hero-horizon-wrap" aria-hidden="true">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcSet={darkSrc} />
          <img
            src={lightSrc}
            alt=""
            aria-hidden="true"
            decoding="async"
            fetchPriority="high"
            className="hpm-hero-horizon"
          />
        </picture>
      </div>
    )
  }

  const isDark = scheme === 'dark'
  return (
    <div
      className={`hpm-hero-horizon-wrap ${isDark ? 'hpm-horizon-dark-active' : 'hpm-horizon-light-active'}`}
      aria-hidden="true"
    >
      <img
        src={isDark ? darkSrc : lightSrc}
        alt=""
        aria-hidden="true"
        decoding="async"
        fetchPriority="high"
        className={`hpm-hero-horizon ${isDark ? 'hpm-hero-horizon-dark' : 'hpm-hero-horizon-light'}`}
      />
    </div>
  )
}

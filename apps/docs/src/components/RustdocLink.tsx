import type { ReactNode } from 'react'

const BASE_PATH = (() => {
  const raw =
    (typeof process !== 'undefined' ? process.env?.DOCS_BASE_PATH : undefined) ??
    '/hcl-position-manager'
  const trimmed = raw.trim().replace(/\/+$/, '')
  if (!trimmed || trimmed === '/') return ''
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`
})()

export interface RustdocLinkProps {
  /** Rustdoc crate identifier (underscored, e.g., `hpm_kernel`). Omit for root rustdoc index. */
  crate?: string
  /** Optional relative path inside the crate rustdoc (e.g., `struct.ConvexRouter.html`). */
  item?: string
  children?: ReactNode
}

function buildRustdocHref(crate?: string, item?: string): string {
  if (!crate) {
    return `${BASE_PATH}/rustdoc/index.html`
  }
  const cleanCrate = crate.replace(/-/g, '_')
  const cleanItem = item ? item.replace(/^\/+/, '') : 'index.html'
  return `${BASE_PATH}/rustdoc/${cleanCrate}/${cleanItem}`
}

/**
 * Plain anchor link to static Rustdoc HTML (bypasses Waku SPA client router so hard navigation
 * lands cleanly on `/rustdoc/**` with zero hydration mismatch).
 */
export function RustdocLink({ crate, item, children }: RustdocLinkProps) {
  const href = buildRustdocHref(crate, item)
  const label = children ?? (crate ? `${crate} rustdoc` : 'Rustdoc API Reference')
  return (
    <a href={href} rel="noopener" className="hpm-rustdoc-link">
      {label}
    </a>
  )
}

export interface StaticAssetLinkProps {
  /** Root-relative static asset path (e.g., `/llms.txt`, `/data/openapi.json`). */
  path: string
  children?: ReactNode
}

function buildStaticAssetHref(assetPath: string): string {
  const clean = assetPath.startsWith('/') ? assetPath : `/${assetPath}`
  return `${BASE_PATH}${clean}`
}

/**
 * Plain anchor link for Stage-1/Stage-3 static JSON, schema, and `llms*.txt` assets so Waku's SPA
 * router never hijacks raw downloads and `DOCS_BASE_PATH` is always applied cleanly.
 */
export function StaticAssetLink({ path, children }: StaticAssetLinkProps) {
  const href = buildStaticAssetHref(path)
  return (
    <a href={href} rel="noopener" className="hpm-rustdoc-link">
      {children ?? path}
    </a>
  )
}

export interface DocsFigureProps {
  /** Root-relative public image path (e.g., `/images/ui/01c-review-desk-sealed-1440.png`). */
  src: string
  alt: string
  caption?: string
}

/**
 * Glacier-framed figure component that prefixes `DOCS_BASE_PATH` on static public images and
 * renders standard Markdown image syntax in raw `.md` mirrors.
 */
export function DocsFigure({ src, alt, caption }: DocsFigureProps) {
  const href = buildStaticAssetHref(src)
  return (
    <figure className="hpm-screenshot-figure">
      <img src={href} alt={alt} loading="lazy" />
      {caption ? <figcaption>{caption}</figcaption> : null}
    </figure>
  )
}

export interface StatusPillProps {
  kind: 'supported' | 'roadmap'
  label: string
}

/**
 * Semantic status pill that renders styled Glacier badges in HTML and clean bold text in `.md` mirrors.
 */
export function StatusPill({ kind, label }: StatusPillProps) {
  const cls = kind === 'supported' ? 'hpm-badge-supported' : 'hpm-badge-roadmap'
  return <span className={cls}>{label}</span>
}

const PIPELINE_STEPS = [
  {
    step: '01',
    title: 'Declarative HCL2',
    detail: '35 SHA-256 ADR-025 modules · zero floats · 19 pure Stage-0 builtins',
  },
  {
    step: '02',
    title: '5-Pass Flow DAG & Convex Router',
    detail: 'Pooling, witness-verified CoW netting, 10k-pool clarabel solver',
  },
  {
    step: '03',
    title: 'Lower & Seal Concrete Bytes',
    detail: 'Weiroll · Makina · Multicall3 + HpmPostConditionGuard pins',
  },
  {
    step: '04',
    title: 'Local REVM 42 Fork Rehearsal',
    detail: '7 scam/drain guards · Dual Valuation (Accounting NAV vs Exit)',
  },
  {
    step: '05',
    title: 'Explicit Approval Gate',
    detail: '6-Zone Safety Screen · ExecutionId + authenticated approval_digest',
  },
  {
    step: '06',
    title: 'Zero-Custody Export',
    detail: 'Hardware-wallet EIP-1559 signing hash (or isolated hpm-exec keystore)',
  },
] as const

/**
 * Responsive Glacier pipeline stepper replacing illegible small-text horizontal SVG diagrams.
 */
export function PipelineStepper() {
  return (
    <ol className="hpm-pipeline" aria-label="Deterministic Fail-Closed Pipeline">
      {PIPELINE_STEPS.map((s) => (
        <li key={s.step} className="hpm-pipeline-step">
          <span className="hpm-pipeline-num">{s.step}</span>
          <strong className="hpm-pipeline-title">{s.title}</strong>
          <span className="hpm-pipeline-detail">{s.detail}</span>
        </li>
      ))}
    </ol>
  )
}

/**
 * Editorial Glacier Ledger landing hero with a clean `markdown` renderer for `index.md`.
 */
export function LandingHero() {
  return (
    <section className="hpm-hero">
      <p className="hpm-hero-eyebrow">GLACIER LEDGER · V1.0.0 · ZERO-CUSTODY RUST</p>
      <h1 className="hpm-hero-title">
        HCL Position Manager <code>hpm</code>
      </h1>
      <p className="hpm-hero-tagline">Plan · Rehearse · Account.</p>
      <p className="hpm-hero-desc">
        Local-first, zero-custody, first-party zero-<code>dyn</code> Rust DeFi position manager.
        Author composable multi-chain strategies in declarative HCL2, optimize with a 5-pass Flow
        DAG and 5-stage convex router, rehearse locally in REVM 42, and export
        hardware-wallet-verifiable unsigned EIP-1559 payloads.
      </p>
      <div className="hpm-hero-actions">
        <a href={`${BASE_PATH}/guides/getting-started`} className="hpm-btn-primary">
          Get Started →
        </a>
        <a href={`${BASE_PATH}/reference/cli`} className="hpm-btn-secondary">
          CLI Reference
        </a>
        <a href={`${BASE_PATH}/api`} className="hpm-btn-secondary">
          HTTP API
        </a>
        <a href={`${BASE_PATH}/guides/rust-sdk`} className="hpm-btn-secondary">
          Rust SDK
        </a>
        <a href={`${BASE_PATH}/rustdoc/index.html`} className="hpm-btn-secondary">
          Rustdoc
        </a>
      </div>
    </section>
  )
}

/**
 * Custom mdast serializer consumed by `vocs markdown-audit` and `assets/md/*.md` output so
 * raw Markdown mirrors emit clean standard Markdown links with zero JSX artifacts.
 */
export const markdown = {
  StatusPill: (props: { label?: string }) => `**[${props?.label ?? ''}]**`,
  PipelineStepper: () =>
    PIPELINE_STEPS.map((s) => `${Number(s.step)}. **${s.title}** — ${s.detail}`).join('\n'),
  LandingHero: () =>
    [
      '# HCL Position Manager (`hpm`)',
      '',
      '> **Plan · Rehearse · Account.** Local-first, zero-custody, first-party zero-`dyn` Rust DeFi strategy compiler, 5-pass Flow DAG optimizer, 5-stage convex router, local REVM 42 simulator, and Glacier Ledger web workbench.',
      '',
      `- [Get Started](${BASE_PATH}/guides/getting-started)`,
      `- [CLI Reference](${BASE_PATH}/reference/cli)`,
      `- [Interactive HTTP API](${BASE_PATH}/api)`,
      `- [Rust SDK](${BASE_PATH}/guides/rust-sdk)`,
      `- [Rustdoc API Reference](${BASE_PATH}/rustdoc/index.html)`,
    ].join('\n'),
  DocsFigure: (props: { src?: string; alt?: string; caption?: string }) => {
    const href = buildStaticAssetHref(props?.src ?? '')
    const alt = props?.alt ?? ''
    return props?.caption ? `![${alt}](${href})\n\n*${props.caption}*` : `![${alt}](${href})`
  },
  RustdocLink: (
    props: { crate?: string; item?: string },
    element: { children: () => string },
  ) => {
    const href = buildRustdocHref(props?.crate, props?.item)
    const childText = typeof element?.children === 'function' ? element.children().trim() : ''
    const label =
      childText || (props?.crate ? `${props.crate} rustdoc` : 'Rustdoc API Reference')
    return `[${label}](${href})`
  },
  StaticAssetLink: (
    props: { path?: string },
    element: { children: () => string },
  ) => {
    const assetPath = props?.path ?? '/'
    const href = buildStaticAssetHref(assetPath)
    const childText = typeof element?.children === 'function' ? element.children().trim() : ''
    const label = childText || assetPath
    return `[${label}](${href})`
  },
}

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
 * lands cleanly on `/rustdoc/**` with zero hydration mismatch), styled exactly like Markdown
 * links through the `data-v` and `data-v-link` hooks that Vocs' own Markdown links carry.
 */
export function RustdocLink({ crate, item, children }: RustdocLinkProps) {
  const href = buildRustdocHref(crate, item)
  const label = children ?? (crate ? `${crate} rustdoc` : 'Rustdoc API Reference')
  return (
    <a href={href} rel="noopener" data-v="" data-v-link="">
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
 * router never hijacks raw downloads and `DOCS_BASE_PATH` is always applied cleanly, styled
 * exactly like Markdown links through the `data-v` and `data-v-link` hooks that Vocs' own
 * Markdown links carry.
 */
export function StaticAssetLink({ path, children }: StaticAssetLinkProps) {
  const href = buildStaticAssetHref(path)
  return (
    <a href={href} rel="noopener" data-v="" data-v-link="">
      {children ?? path}
    </a>
  )
}

export interface AddressTableProps {
  children?: ReactNode
}

/**
 * Wrapper xtask puts around each chain's contract table on `/reference/protocols/contracts`, so
 * `_root.css` can stack the table as records on any column too narrow for its addresses. The
 * Markdown mirrors keep only the table.
 */
export function AddressTable({ children }: AddressTableProps) {
  return <div className="hpm-address-table">{children}</div>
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

const DIRECTORY_ITEMS = [
  {
    title: 'Using the CLI',
    summary:
      'Run a strategy from init to execute, read the safety screen, and choose a signing mode.',
    href: '/guides/cli',
  },
  {
    title: 'HCL and protocols',
    summary: 'Write strategies in HCL using built-in or custom protocol modules.',
    href: '/guides/hcl',
  },
  {
    title: 'Rust SDK',
    summary: 'Embed the hpm crates in your own Rust code, with compiled examples and Rustdoc.',
    href: '/guides/rust-sdk',
  },
  {
    title: 'For agents',
    summary:
      'Read these docs as llms.txt or Markdown mirrors, plus the OpenAPI spec and JSON schemas.',
    href: '/guides/agents',
  },
] as const

/**
 * Hairline-separated 2x2 documentation index: one link and one sentence per section.
 */
export function DocsDirectory() {
  return (
    <section className="hpm-directory" aria-label="Documentation sections">
      {DIRECTORY_ITEMS.map((item) => (
        <div key={item.href} className="hpm-directory-item">
          <h2 className="hpm-directory-title">
            <a href={`${BASE_PATH}${item.href}`}>{item.title}</a>
          </h2>
          <p className="hpm-directory-summary">{item.summary}</p>
        </div>
      ))}
    </section>
  )
}

/**
 * Open, borderless landing hero: what hpm is, one primary action, and quiet reference links.
 */
export function LandingHero() {
  return (
    <section className="hpm-hero">
      <h1 className="hpm-hero-title">HCL Position Manager</h1>
      <p className="hpm-hero-desc">
        hpm is a local-first DeFi position manager in Rust. Write strategies as
        Terraform-style HCL files, rehearse them on a local fork (REVM), and export unsigned
        EIP&#8209;1559 transactions.
      </p>
      <div className="hpm-hero-actions">
        <a href={`${BASE_PATH}/guides/getting-started`} className="hpm-btn-primary">
          Get Started
        </a>
        <a href={`${BASE_PATH}/rustdoc/index.html`} className="hpm-btn-secondary">
          Rustdoc API
        </a>
      </div>
      <p className="hpm-hero-links">
        <a href={`${BASE_PATH}/reference/cli`}>CLI Reference</a>
        <span aria-hidden="true">·</span>
        <a href={`${BASE_PATH}/api`}>HTTP API</a>
        <span aria-hidden="true">·</span>
        <a href={`${BASE_PATH}/reference/crates`}>Rust Crates</a>
        <span aria-hidden="true">·</span>
        <a href={`${BASE_PATH}/llms.txt`}>llms.txt</a>
      </p>
    </section>
  )
}

/**
 * Custom mdast serializer consumed by `vocs markdown-audit` and `assets/md/*.md` output so
 * raw Markdown mirrors emit clean standard Markdown links with zero JSX artifacts.
 */
export const markdown = {
  AddressTable: (_props: unknown, element: { renderChildren: () => unknown[] }) =>
    typeof element?.renderChildren === 'function' ? element.renderChildren() : [],
  StatusPill: (props: { label?: string }) => `**[${props?.label ?? ''}]**`,
  DocsDirectory: () =>
    DIRECTORY_ITEMS.map(
      (item) => `## [${item.title}](${BASE_PATH}${item.href})\n\n${item.summary}`,
    ).join('\n\n'),
  LandingHero: () =>
    [
      '# HCL Position Manager',
      '',
      'hpm is a local-first DeFi position manager in Rust. Write strategies as Terraform-style HCL files, rehearse them on a local fork (REVM), and export unsigned EIP-1559 transactions.',
      '',
      `- [Get Started](${BASE_PATH}/guides/getting-started)`,
      `- [Rustdoc API](${BASE_PATH}/rustdoc/index.html)`,
      `- [CLI Reference](${BASE_PATH}/reference/cli)`,
      `- [HTTP API](${BASE_PATH}/api)`,
      `- [Rust Crates](${BASE_PATH}/reference/crates)`,
      `- [llms.txt](${BASE_PATH}/llms.txt)`,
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

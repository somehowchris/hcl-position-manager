import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vocs/config'
import {
  cliReferenceSidebar,
  cratesReferenceSidebar,
  hclReferenceSidebar,
  protocolsReferenceSidebar,
} from './sidebar-generated.ts'

const CONFIG_DIR = path.dirname(fileURLToPath(import.meta.url))
const DOCS_DIR = path.join(CONFIG_DIR, 'docs')

function normalizeBasePath(raw: string | undefined): string {
  const trimmed = (raw ?? '/hcl-position-manager').trim().replace(/\/+$/, '')
  if (!trimmed || trimmed === '/') return ''
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`
}

const BASE_PATH = normalizeBasePath(process.env.DOCS_BASE_PATH)
const SITE_ORIGIN = (process.env.DOCS_SITE_ORIGIN ?? 'https://somehowchris.github.io')
  .trim()
  .replace(/\/+$/, '')
const CANONICAL_PREFIX = `${SITE_ORIGIN}${BASE_PATH}`

function extractRegion(content: string, regionName: string): string {
  const lines = content.split(/\r?\n/)
  const startRe = new RegExp(`(?://|#)\\s*#region\\s+${regionName}\\b`)
  const endRe = new RegExp(`(?://|#)\\s*#endregion\\s+${regionName}\\b`)
  let inside = false
  const out: string[] = []
  for (const line of lines) {
    if (!inside && startRe.test(line)) {
      inside = true
      continue
    }
    if (inside && endRe.test(line)) {
      break
    }
    if (inside) {
      out.push(line)
    }
  }
  return out.length > 0 ? out.join('\n') : content.trimEnd()
}

function expandIncludeDirectives(markdown: string): string {
  const lines = markdown.split(/\r?\n/)
  const out: string[] = []
  const includeRe = /^\s*(?:\/\/|#)\s*\[!include\s+~\/([^\s\]]+)\]\s*$/

  for (const line of lines) {
    const match = includeRe.exec(line)
    if (!match) {
      out.push(line)
      continue
    }
    const targetSpec = match[1]
    const colonIdx = targetSpec.lastIndexOf(':')
    const relFile = colonIdx > 0 ? targetSpec.slice(0, colonIdx) : targetSpec
    const region = colonIdx > 0 ? targetSpec.slice(colonIdx + 1) : undefined

    const absFile = path.resolve(DOCS_DIR, relFile)
    if (fs.existsSync(absFile)) {
      const raw = fs.readFileSync(absFile, 'utf8')
      const expanded = region ? extractRegion(raw, region) : raw.trimEnd()
      out.push(expanded)
    } else {
      throw new Error(`markdown.output.transform: missing [!include ~/${targetSpec}] target at ${absFile}`)
    }
  }

  return out.join('\n')
}

function prefixBasePathLinks(markdown: string): string {
  if (!BASE_PATH) return markdown
  const escapedBase = BASE_PATH.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const relLinkRe = new RegExp(`\\]\\(\\/(?!${escapedBase.slice(1)}(?:\\/|$)|\\/)`, 'g')
  return markdown
    .replaceAll(`](${SITE_ORIGIN}/`, `](${CANONICAL_PREFIX}/`)
    .replace(relLinkRe, `](${CANONICAL_PREFIX}/`)
}

export default defineConfig({
  title: 'hpm',
  titleTemplate: '%s – HCL Position Manager (hpm)',
  description:
    'Local-first, zero-custody, zero-dyn Rust DeFi strategy compiler, 5-pass Flow DAG optimizer, convex router, local REVM 42 simulator, and Glacier Ledger web workbench.',
  rootDir: CONFIG_DIR,
  srcDir: 'docs',
  pagesDir: 'pages',
  outDir: 'docs/dist',
  basePath: BASE_PATH || undefined,
  renderStrategy: 'full-static',
  accentColor: 'light-dark(#0b688a, #5bc4e4)',
  head: {
    style: [
      {
        innerHTML: fs.readFileSync(path.join(DOCS_DIR, 'styles.css'), 'utf8'),
      },
    ],
  },
  editLink: {
    pattern: 'https://github.com/somehowchris/hcl-position-manager/edit/main/apps/docs/docs/pages/:path',
    text: 'Edit on GitHub',
  },
  socials: [
    {
      icon: 'github',
      link: 'https://github.com/somehowchris/hcl-position-manager',
    },
  ],
  openapi: [
    {
      spec: path.join(CONFIG_DIR, 'openapi/openapi.vocs.json'),
      path: '/api',
    },
  ],
  markdown: {
    output: {
      validation: 'fail',
      transform({ index, pages }) {
        const nextPages = Object.fromEntries(
          Object.entries(pages).map(([route, content]) => [
            route,
            prefixBasePathLinks(expandIncludeDirectives(content)),
          ]),
        )
        const nextIndex = prefixBasePathLinks(index)
        return {
          index: nextIndex,
          pages: nextPages,
        }
      },
    },
  },
  topNav: [
    { text: 'Guides', link: '/guides/getting-started', match: '/guides' },
    { text: 'CLI & HCL', link: '/reference/cli', match: '/reference/cli' },
    { text: 'Protocols', link: '/reference/protocols', match: '/reference/protocols' },
    { text: 'HTTP API', link: '/api', match: '/api' },
    { text: 'Rust Crates', link: '/reference/crates', match: '/reference/crates' },
    { text: 'Rustdoc', link: `${CANONICAL_PREFIX}/rustdoc/index.html` },
    { text: 'llms.txt', link: `${CANONICAL_PREFIX}/llms.txt` },
  ],
  sidebar: [
    {
      text: 'Getting Started',
      items: [
        { text: 'Overview & Safety Model', link: '/guides/getting-started' },
        { text: 'CLI Operator Guide', link: '/guides/cli' },
        { text: 'Glacier Ledger Web UI', link: '/guides/web-ui' },
        { text: 'Deployment & eRPC Quorum', link: '/guides/deployment' },
      ],
    },
    {
      text: 'HCL & Protocols',
      items: [
        { text: 'HCL Language & Compiler', link: '/guides/hcl' },
        { text: 'Built-in Protocols (ADR-025)', link: '/guides/protocols' },
        { text: 'Authoring a Custom Protocol', link: '/guides/custom-protocol' },
        { text: 'Remote Git HCL Modules', link: '/guides/remote-hcl' },
      ],
    },
    {
      text: 'Rust SDK & Agents',
      items: [
        { text: 'Rust Crates SDK (Zero-dyn)', link: '/guides/rust-sdk' },
        { text: 'Agent Quickstart & Schemas', link: '/guides/agents' },
      ],
    },
    {
      text: 'Reference — CLI',
      collapsed: true,
      items: cliReferenceSidebar,
    },
    {
      text: 'Reference — HCL',
      collapsed: true,
      items: hclReferenceSidebar,
    },
    {
      text: 'Reference — Protocols & Contracts',
      collapsed: true,
      items: protocolsReferenceSidebar,
    },
    {
      text: 'Reference — Rust Crates',
      collapsed: true,
      items: cratesReferenceSidebar,
    },
  ],
})

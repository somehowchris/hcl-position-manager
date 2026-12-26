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
const DOCS_REAL_DIR = fs.realpathSync(DOCS_DIR)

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
const INCLUDE_LINE_RE = /^\s*(?:\/\/|#)\s*\[!include\s+~\/([^\s\]]+)\]\s*$/
const SITE_LINK_PREFIX = `](${SITE_ORIGIN}/`
const CANONICAL_LINK_PREFIX = `](${CANONICAL_PREFIX}/`
const REL_LINK_RE = BASE_PATH
  ? new RegExp(
      `\\]\\(\\/(?!${BASE_PATH.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').slice(1)}(?:\\/|$)|\\/)`,
      'g',
    )
  : null

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function extractRegion(content: string, regionName: string): string {
  const lines = content.split(/\r?\n/)
  const escaped = escapeRegExp(regionName)
  const startRe = new RegExp(`(?://|#)\\s*#region\\s+${escaped}\\b`)
  const endRe = new RegExp(`(?://|#)\\s*#endregion\\s+${escaped}\\b`)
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

function expandIncludeDirectives(
  markdown: string,
  fileCache: Map<string, string>,
  includeCache: Map<string, string>,
): string {
  if (!markdown.includes('[!include')) {
    return markdown.includes('\r') ? markdown.replaceAll('\r\n', '\n') : markdown
  }
  const lines = markdown.split(/\r?\n/)
  const out: string[] = []

  for (const line of lines) {
    if (!line.includes('[!include')) {
      out.push(line)
      continue
    }
    const match = INCLUDE_LINE_RE.exec(line)
    if (!match) {
      out.push(line)
      continue
    }
    const targetSpec = match[1]
    let expanded = includeCache.get(targetSpec)
    if (expanded === undefined) {
      const colonIdx = targetSpec.lastIndexOf(':')
      const relFile = colonIdx > 0 ? targetSpec.slice(0, colonIdx) : targetSpec
      const region = colonIdx > 0 ? targetSpec.slice(colonIdx + 1) : undefined

      let raw = fileCache.get(relFile)
      if (raw === undefined) {
        const absFile = path.resolve(DOCS_DIR, relFile)
        if (!fs.existsSync(absFile)) {
          throw new Error(
            `markdown.output.transform: missing [!include ~/${targetSpec}] target at ${absFile}`,
          )
        }
        // Confined as Vocs confines its own includes: the resolved real path (`..`, symlinks)
        // must stay under docs/, so the Markdown mirrors and llms-full.txt cannot publish a repo
        // file such as an internal review or the held-out example 04.
        const realFile = fs.realpathSync(absFile)
        if (realFile !== DOCS_REAL_DIR && !realFile.startsWith(DOCS_REAL_DIR + path.sep)) {
          throw new Error(
            `markdown.output.transform: [!include ~/${targetSpec}] resolves outside ${DOCS_REAL_DIR}: ${realFile}`,
          )
        }
        raw = fs.readFileSync(realFile, 'utf8')
        fileCache.set(relFile, raw)
      }
      expanded = region ? extractRegion(raw, region) : raw.trimEnd()
      includeCache.set(targetSpec, expanded)
    }
    out.push(expanded)
  }

  return out.join('\n')
}

function prefixBasePathLinks(markdown: string): string {
  if (!REL_LINK_RE || !markdown.includes('](')) return markdown
  let result = markdown
  if (result.includes(SITE_LINK_PREFIX)) {
    result = result.replaceAll(SITE_LINK_PREFIX, CANONICAL_LINK_PREFIX)
  }
  if (result.includes('](/')) {
    result = result.replace(REL_LINK_RE, CANONICAL_LINK_PREFIX)
  }
  return result
}

export default defineConfig({
  title: 'hpm',
  titleTemplate: '%s – HCL Position Manager (hpm)',
  description:
    'Local-first, zero-custody DeFi position manager in Rust. Write strategies in HCL, rehearse them on a local fork, and export unsigned transactions.',
  rootDir: CONFIG_DIR,
  srcDir: 'docs',
  pagesDir: 'pages',
  outDir: 'docs/dist',
  basePath: BASE_PATH || undefined,
  renderStrategy: 'full-static',
  // Shell examples use `# comment` lines; only `$` marks a prompt, so comments stay comments
  // (muted, copyable as part of the block) instead of being treated as root prompts.
  // github-light colours below 4.5:1 on the bone code block are replaced: the keyword red by
  // GitHub's darker red (the approved look), the comment grey, orange and green by Glacier
  // Ledger inks. The orange and green are unused today and replaced so new samples stay AA.
  // github-dark-dimmed's comment grey becomes the muted ink, which stays AA on a highlighted
  // line too. The themes are Vocs' defaults, pinned so the replacement keys always match them.
  codeHighlight: {
    shellPrompt: { promptChars: ['$'] },
    themes: { light: 'github-light', dark: 'github-dark-dimmed' },
    colorReplacements: {
      'github-light': {
        '#d73a49': '#b31d28',
        '#6a737d': 'var(--gl-ink-3)',
        '#e36209': 'var(--gl-ember-ink)',
        '#22863a': 'var(--gl-lagoon-ink)',
      },
      'github-dark-dimmed': {
        '#768390': 'var(--gl-ink-3)',
      },
    },
  },
  // Vocs writes the accent as an inline style on <html>, so it is set here; the value comes
  // from the generated Glacier Ledger palette in docs/glacier-tokens.generated.css.
  accentColor: 'var(--gl-glacier)',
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
  // The generated reference pins samples to loopback. The Vite plugin removes
  // Scalar's interactive client so no session is entered or stored on this site.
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
        const fileCache = new Map<string, string>()
        const includeCache = new Map<string, string>()
        const nextPages = Object.fromEntries(
          Object.entries(pages).map(([route, content]) => [
            route,
            prefixBasePathLinks(expandIncludeDirectives(content, fileCache, includeCache)),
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
      text: 'Start',
      items: [
        { text: 'Overview', link: '/guides/getting-started' },
        { text: 'Using the CLI', link: '/guides/cli' },
        { text: 'Web UI', link: '/guides/web-ui' },
        { text: 'Deployment', link: '/guides/deployment' },
      ],
    },
    {
      text: 'HCL & Protocols',
      items: [
        { text: 'HCL Language', link: '/guides/hcl' },
        { text: 'Built-in Protocols', link: '/guides/protocols' },
        { text: 'Custom Protocols', link: '/guides/custom-protocol' },
        { text: 'Remote Modules', link: '/guides/remote-hcl' },
      ],
    },
    {
      text: 'Integrate',
      items: [
        { text: 'Rust SDK', link: '/guides/rust-sdk' },
        { text: 'For Agents', link: '/guides/agents' },
      ],
    },
    {
      text: 'CLI Reference',
      collapsed: true,
      items: cliReferenceSidebar,
    },
    {
      text: 'HCL Reference',
      collapsed: true,
      items: hclReferenceSidebar,
    },
    {
      text: 'Protocols & Contracts',
      collapsed: true,
      items: protocolsReferenceSidebar,
    },
    {
      text: 'Crate Reference',
      collapsed: true,
      items: cratesReferenceSidebar,
    },
  ],
})

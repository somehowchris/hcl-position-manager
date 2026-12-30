import { readFileSync } from 'node:fs'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'
import { vocs } from 'vocs/vite'

const SEARCH_MDX_HELPERS_ID = '\0hpm:vocs-search-mdx-helpers'

// Exact 4 pure-AST helpers that `vocs/dist/internal/search.js` imports from `./mdx.js`.
// Isolating them keeps `dist/server/assets` decoupled from `@shikijs/rehype` and 122 Shiki grammars.
const SEARCH_MDX_HELPERS_CODE = `
import * as UnistUtil from 'unist-util-visit'

const CODE_INLINE_CACHE_REGEX = /^\\/\\/ @twoslash-cache:[ \\t]*([^\\r\\n]*)(?:\\r?\\n|$)/gm

function maskPromptBodies(markdown) {
  let codeFence
  let promptFenceSize = 0
  return markdown
    .split(/(?<=\\n)/)
    .map((line) => {
      const value = line.replace(/\\r?\\n$/, '')
      if (promptFenceSize) {
        const closing = value.match(/^ {0,3}(:{3,})[ \\t]*$/)?.[1]
        if (closing && closing.length >= promptFenceSize) {
          promptFenceSize = 0
          return line
        }
        return line.replace(/[^\\r\\n]/g, 'x')
      }
      if (codeFence) {
        const closing = value.match(/^ {0,3}(\`{3,}|~{3,})[ \\t]*$/)?.[1]
        if (closing && closing[0] === codeFence[0] && closing.length >= codeFence.length)
          codeFence = undefined
        return line
      }
      const nextCodeFence = value.match(/^ {0,3}(\`{3,}|~{3,})/)?.[1]
      if (nextCodeFence) {
        const info = value.slice(value.indexOf(nextCodeFence) + nextCodeFence.length)
        if (nextCodeFence[0] === '~' || !info.includes('\`'))
          codeFence = nextCodeFence
        return line
      }
      const promptFence = value.match(/^ {0,3}(:{3,})prompt[ \\t]*$/)?.[1]
      if (promptFence)
        promptFenceSize = promptFence.length
      return line
    })
    .join('')
}

export function remarkPrompt(options = {}) {
  const parser = this.parser
  if (!parser)
    throw new Error('\`remarkPrompt\` requires a parser')
  this.parser = (document, file) => parser(maskPromptBodies(document), file)
  return (tree, file) => {
    const raw = typeof file.value === 'string' ? file.value : file.value?.toString()
    if (!raw)
      return
    UnistUtil.visit(tree, (node, index, parent) => {
      if (node.type !== 'containerDirective')
        return
      if (node.name !== 'prompt')
        return
      if (index === undefined || !parent)
        return
      const start = node.position?.start.offset
      const end = node.position?.end.offset
      if (start === undefined || end === undefined)
        return
      const source = raw.slice(start, end)
      const bodyStart = source.indexOf('\\n')
      if (bodyStart === -1)
        return
      const closingStart = source.lastIndexOf('\\n')
      const closingLine = source.slice(closingStart + 1).replace(/\\r$/, '')
      const bodyEnd = /^[ \\t]*:{3,}[ \\t]*$/.test(closingLine) ? closingStart : source.length
      const value = source.slice(bodyStart + 1, bodyEnd)
      const replacement = options.output === 'code'
        ? { type: 'code', lang: 'prompt', value }
        : {
            type: 'paragraph',
            children: [],
            data: {
              hName: 'pre',
              hProperties: {
                'data-v-prompt': value,
              },
            },
          }
      parent.children.splice(index, 1, replacement)
      return UnistUtil.SKIP
    })
  }
}

export function remarkStripInlineCache() {
  return (tree) => {
    UnistUtil.visit(tree, 'code', (node) => {
      node.value = node.value.replace(CODE_INLINE_CACHE_REGEX, '')
    })
  }
}

export function extractSubheading(children) {
  const lastChild = children[children.length - 1]
  if (!isText(lastChild) || !lastChild.value.endsWith(']'))
    return
  for (let index = children.length - 1; index >= 0; index--) {
    const child = children[index]
    if (!isText(child))
      continue
    const openIndex = child.value.lastIndexOf(' [')
    if (openIndex === -1)
      continue
    const headingChildren = clonePhrasingContent(children.slice(0, index))
    const headingText = child.value.slice(0, openIndex)
    if (headingText)
      headingChildren.push({ ...child, value: headingText })
    const subheadingChildren = clonePhrasingContent(children.slice(index + 1))
    const subheadingText = child.value.slice(openIndex + 2)
    if (subheadingText)
      subheadingChildren.unshift({ ...child, value: subheadingText })
    const finalChild = subheadingChildren[subheadingChildren.length - 1]
    if (!isText(finalChild))
      return
    finalChild.value = finalChild.value.slice(0, -1)
    return {
      headingChildren,
      subheadingChildren: subheadingChildren.filter((child) => !isText(child) || child.value.length > 0),
    }
  }
  return undefined
}

export function getPhrasingContentText(children) {
  return children.map(getPhrasingNodeText).join('')
}

function clonePhrasingContent(children) {
  return children.map((child) => structuredClone(child))
}

function getPhrasingNodeText(child) {
  if ('value' in child && typeof child.value === 'string')
    return child.value
  if ('children' in child)
    return getPhrasingContentText(child.children)
  if ('alt' in child && typeof child.alt === 'string')
    return child.alt
  return ''
}

function isText(child) {
  return child?.type === 'text'
}
`

// Narrow client-side CodeToHtml from full `shiki/bundle/web` + `@pierre/highlights`
// to `shiki/core` + JS regex engine with the 2 themes pinned in `vocs.config.ts`
// and lazy dynamic imports for ONLY the languages highlighted on the client
// (OpenAPI CodeSample emits `bash`, `ts`, and `json`; Markdown fenced blocks are
// already pre-highlighted on the server by `@shikijs/rehype`, and custom grammars
// such as HCL are supplied via `virtual:vocs/langs`).
const SLIM_CODE_TO_HTML_HIGHLIGHTER = `
const PINNED_THEMES = {
  'github-light': () => import('shiki/themes/github-light.mjs'),
  'github-dark-dimmed': () => import('shiki/themes/github-dark-dimmed.mjs'),
}
const LANG_LOADERS = {
  bash: () => import('shiki/langs/bash.mjs'),
  sh: () => import('shiki/langs/bash.mjs'),
  shell: () => import('shiki/langs/bash.mjs'),
  shellscript: () => import('shiki/langs/bash.mjs'),
  zsh: () => import('shiki/langs/bash.mjs'),
  json: () => import('shiki/langs/json.mjs'),
  typescript: () => import('shiki/langs/typescript.mjs'),
  ts: () => import('shiki/langs/typescript.mjs'),
}
const SPECIAL_LANGS = new Set(['txt', 'text', 'plaintext', 'plain', 'ansi'])

let highlighterPromise
function getHighlighter() {
  if (!highlighterPromise)
    highlighterPromise = (async () => {
      const [
        { createHighlighterCore, hastToHtml },
        { createJavaScriptRegexEngine },
        { langs },
      ] = await Promise.all([
        import('shiki/core'),
        import('shiki/engine/javascript'),
        import('virtual:vocs/langs'),
      ])
      const { codeHighlight } = config
      const { langAlias = {}, themes } = codeHighlight
      const extraLanguages = new Map(
        langs.flatMap((lang) =>
          [lang.name, ...(lang.aliases ?? [])].map((name) => [name, lang]),
        ),
      )
      const themeNames = [...new Set(typeof themes === 'string' ? [themes] : Object.values(themes))]
      const loadedThemes = await Promise.all(
        themeNames.map(async (name) => {
          const loader = PINNED_THEMES[name]
          if (!loader)
            throw new Error(\`Unsupported docs Shiki theme: \${name}\`)
          const mod = await loader()
          return mod.default ?? mod
        }),
      )
      let shikiPromise
      const loadingLangs = new Map()
      async function render(code, options) {
        shikiPromise ??= createHighlighterCore({
          themes: loadedThemes,
          langs: [],
          engine: createJavaScriptRegexEngine({ forgiving: true }),
        })
        const highlighter = await shikiPromise
        const lang = options.lang
        if (!SPECIAL_LANGS.has(lang) && !highlighter.getLoadedLanguages().includes(lang)) {
          let pending = loadingLangs.get(lang)
          if (!pending) {
            const extraLanguage = extraLanguages.get(lang)
            if (extraLanguage) {
              pending = highlighter.loadLanguage(extraLanguage)
            } else {
              const loader = LANG_LOADERS[lang]
              if (loader)
                pending = loader().then((mod) => highlighter.loadLanguage(mod.default ?? mod))
            }
            if (pending)
              loadingLangs.set(lang, pending)
          }
          if (pending)
            await pending
        }
        return highlighter.codeToHast(code, options)
      }
      void applyTokenColors(render, themes)
      return {
        async codeToHtml(code, lang, shrinkIndent, dimRanges, lineAnchors, anchorRanges, colorRanges) {
          const base = langAlias[lang] ?? lang
          const extraLanguage = extraLanguages.get(base)
          const resolvedLang =
            extraLanguage?.name ??
            (base in LANG_LOADERS || SPECIAL_LANGS.has(base) ? base : 'txt')
          const decorations = [
            ...(dimRanges ?? [])
              .filter(([start, end]) => start >= 0 && end <= code.length && start < end)
              .map(([start, end]) => ({
                start,
                end,
                properties: { 'data-v-openapi-placeholder': '' },
              })),
            ...(anchorRanges ?? [])
              .filter(({ range: [start, end] }) => start >= 0 && end <= code.length && start < end)
              .map(({ range: [start, end], id }) => ({
                start,
                end,
                properties: {
                  'data-anchor': id,
                  'data-v-openapi-anchor': '',
                  'data-v-openapi-token': 'value',
                },
              })),
            ...(colorRanges ?? [])
              .filter(({ range: [start, end] }) => start >= 0 && end <= code.length && start < end)
              .map(({ range: [start, end], kind }) => ({
                start,
                end,
                properties: { 'data-v-openapi-token': kind },
              })),
          ]
          const hast = await render(code, {
            defaultColor: 'light-dark()',
            lang: resolvedLang,
            rootStyle: false,
            meta: { 'data-v-overflow-fade': true },
            themes,
            transformers: [
              ...(shrinkIndent ? [transformerShrinkIndent()] : []),
              ...(lineAnchors ? [transformerLineAnchors(lineAnchors)] : []),
            ],
            ...(decorations.length > 0 ? { decorations } : {}),
          })
          const pre = hast.children[0]
          if (pre && pre.type === 'element' && pre.tagName === 'pre')
            pre.children.push({
              type: 'element',
              tagName: 'div',
              properties: { 'data-v-overflow-sentinel': true },
              children: [],
            })
          return hastToHtml(hast)
        },
      }
    })()
  return highlighterPromise
}
`

function docsAssetDietPlugin(): Plugin {
  const manifest = new URL('../package.json', import.meta.resolve('vocs'))
  const { version } = JSON.parse(readFileSync(manifest, 'utf8'))
  if (version !== '2.14.1')
    throw new Error(`hpm-docs-asset-diet: review the CodeToHtml transform for Vocs ${version}`)

  return {
    name: 'hpm-docs-asset-diet',
    enforce: 'pre',
    resolveId(source, importer) {
      if (!importer)
        return
      const cleanImporter = importer.split('?')[0].replaceAll('\\', '/')
      if (
        /\/vocs\/(?:dist|src)\/internal\/search\.(?:js|ts)$/.test(cleanImporter) &&
        /^\.\/mdx(?:\.(?:js|ts))?$/.test(source)
      )
        return SEARCH_MDX_HELPERS_ID
    },
    load(id) {
      if (id === SEARCH_MDX_HELPERS_ID)
        return SEARCH_MDX_HELPERS_CODE
    },
    transform(code, id) {
      const cleanId = id.split('?')[0].replaceAll('\\', '/')
      if (/\/vocs\/(?:dist|src)\/server\/og-assets\.(?:js|ts)$/.test(cleanId)) {
        // Zero OG image routes exist in apps/docs; drop @takumi-rs/wasm (3.18 MB x2) & Geist font.
        return `
          export const ImageResponse = undefined
          export const font = new ArrayBuffer(0)
          export const wasm = ''
        `
      }
      if (/\/vocs\/(?:dist|src)\/internal\/icons\.(?:js|ts)$/.test(cleanId)) {
        // Drop @iconify-json packs (8.65 MB); openapi.rs rejects webhooks and docs use no FileTree/Card icon sets.
        return `
          export const builtinIcons = {}
          export const sortedBuiltins = []
          export function matchIcon() { return undefined }
          export function resolveIconSync(icon) {
            return typeof icon === 'string' && icon.startsWith('<svg') ? icon : undefined
          }
          export async function resolveIcon(icon) {
            return resolveIconSync(icon)
          }
        `
      }
      if (/\/vocs\/(?:dist|src)\/react\/internal\/CodeToHtml\.client\.(?:js|tsx)$/.test(cleanId)) {
        const skeleton = 'return _jsx(Skeleton, { code: code });'
        const start = code.indexOf('let highlighterPromise;')
        const end = code.indexOf('const cache = new Map();')
        const component = code.slice(0, start)
        if (start === -1 || end <= start || !component.includes(skeleton))
          throw new Error(`hpm-docs-asset-diet: unexpected CodeToHtml.client structure in ${cleanId}`)

        // Only OpenAPI requests supply both anchor arrays (even when empty).
        // Keep Vocs's skeleton for responses, empty snippets and Twoslash hovers.
        const pending = `
          if (!shrinkIndent && lineAnchors && anchorRanges && code.trim())
            return _jsx(PlainApiRequest, { code, lineAnchors, anchorRanges });
          ${skeleton}
        `
        return `${component.replace(skeleton, pending)}
          import { PlainApiRequest } from '/src/components/PlainApiRequest.tsx'
          ${SLIM_CODE_TO_HTML_HIGHLIGHTER}
          ${code.slice(end)}`
      }
    },
  }
}

export default defineConfig({
  publicDir: 'docs/public',
  build: { outDir: 'docs/dist' },
  plugins: [
    react(),
    vocs(),
    docsAssetDietPlugin(),
    {
      // Vocs 2.14.1 bundles Scalar and its localStorage auth store behind this
      // provider. Keep the reference and samples, with no live client or Try UI.
      name: 'hpm-read-only-openapi',
      enforce: 'pre',
      transform(_code, id) {
        if (!/\/vocs\/(?:dist|src)\/react\/internal\/openapi\/Playground\.client\.(?:js|tsx)$/.test(id))
          return
        return `
          export function PlaygroundProvider({ children }) { return children }
          export function TestRequestButton() { return null }
        `
      },
    },
  ],
})

import { Fragment, type ReactNode } from 'react'

type RequestProps = {
  code: string
  lineAnchors: (string | undefined)[]
  anchorRanges: { id: string; range: [number, number] }[]
}

// Vocs supplies the current display variant, including any collapsed body.
// Match Shiki's line layout and textContent until highlighting succeeds.
export function PlainApiRequest({ code, lineAnchors, anchorRanges }: RequestProps) {
  const paths = [...anchorRanges].sort((a, b) => a.range[0] - b.range[0])
  let offset = 0
  const lines = code.split('\n').map((line, index) => {
    const end = offset + line.length
    const parts: ReactNode[] = []
    // Query anchors cover a line. Path anchors cover only the encoded value
    // within the URL, with offsets measured from the start of the snippet.
    for (const { id, range: [from, to] } of paths) {
      if (from < offset || to <= from || to > end) continue
      parts.push(
        code.slice(offset, from),
        <span key={from} data-anchor={id} data-v-openapi-anchor>{code.slice(from, to)}</span>,
      )
      offset = to
    }
    parts.push(code.slice(offset, end))
    offset = end + 1
    return (
      <Fragment key={index}>
        {index > 0 && '\n'}
        <span className="line" data-anchor={lineAnchors[index]}>{parts}</span>
      </Fragment>
    )
  })
  return (
    <div>
      <pre className="shiki" tabIndex={0} data-v-overflow-fade>
        <code>{lines}</code>
        <div data-v-overflow-sentinel />
      </pre>
    </div>
  )
}

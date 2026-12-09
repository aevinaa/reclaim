import type { KeyboardEvent, ReactNode } from 'react'

export interface Column<T> {
  key: string
  header: ReactNode
  render: (row: T) => ReactNode
  className?: string
  /** Hide the column below this breakpoint. */
  hideBelow?: 'sm' | 'md' | 'lg' | 'xl' | '2xl'
  /** Allow text to wrap (cells are single-line by default). */
  wrap?: boolean
  align?: 'left' | 'right'
}

const hideClass = {
  sm: 'hidden sm:table-cell',
  md: 'hidden md:table-cell',
  lg: 'hidden lg:table-cell',
  xl: 'hidden xl:table-cell',
  '2xl': 'hidden 2xl:table-cell',
} as const

interface DataTableProps<T> {
  columns: Column<T>[]
  rows: T[]
  rowKey: (row: T) => string
  onRowClick?: (row: T) => void
  selectedKey?: string | null
  empty?: ReactNode
  caption?: string
  dense?: boolean
}

/**
 * Unboxed table. Text aligns with the surrounding section; row highlights
 * bleed 12px past the text edge so hover states never crowd the content.
 */
export function DataTable<T>({ columns, rows, rowKey, onRowClick, selectedKey, empty, caption, dense }: DataTableProps<T>) {
  const pad = dense ? 'py-2.5' : 'py-3'
  const onKey = (e: KeyboardEvent<HTMLTableRowElement>, row: T) => {
    if (onRowClick && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault()
      onRowClick(row)
    }
  }
  return (
    <div className="-mx-3 overflow-x-auto">
      <table className="w-full border-collapse text-left text-[14.5px]">
        {caption && <caption className="sr-only">{caption}</caption>}
        <thead>
          <tr className="border-b border-line">
            {columns.map((c) => (
              <th
                key={c.key}
                scope="col"
                className={`whitespace-nowrap px-3 pb-3 text-[12.5px] font-medium text-faint ${c.align === 'right' ? 'text-right' : ''} ${c.hideBelow ? hideClass[c.hideBelow] : ''} ${c.className ?? ''}`}
              >
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="px-3 py-12 text-center text-[15px] text-muted">
                {empty ?? 'No records.'}
              </td>
            </tr>
          )}
          {rows.map((row) => {
            const key = rowKey(row)
            const selected = selectedKey === key
            return (
              <tr
                key={key}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={onRowClick ? (e) => onKey(e, row) : undefined}
                tabIndex={onRowClick ? 0 : undefined}
                aria-selected={onRowClick ? selected : undefined}
                className={`border-b border-line/70 last:border-0 ${
                  onRowClick
                    ? 'cursor-pointer transition-colors duration-[var(--dur-control)] hover:bg-white/[0.035] focus-visible:bg-white/[0.05] focus-visible:shadow-[inset_0_0_0_1.5px_rgb(61_179_159/0.6)] focus-visible:outline-none active:bg-white/[0.06]'
                    : ''
                } ${selected ? 'bg-white/[0.05]' : ''}`}
              >
                {columns.map((c, i) => (
                  <td
                    key={c.key}
                    className={`relative px-3 ${pad} align-middle ${c.wrap ? '' : 'whitespace-nowrap'} ${c.align === 'right' ? 'text-right' : ''} ${c.hideBelow ? hideClass[c.hideBelow] : ''} ${c.className ?? ''}`}
                  >
                    {i === 0 && onRowClick && (
                      <span
                        aria-hidden
                        className={`absolute inset-y-2 left-0 w-[3px] origin-center rounded-full bg-accent transition-[transform,opacity] duration-[var(--dur-state)] ease-[var(--ease-out)] ${
                          selected ? 'scale-y-100 opacity-100' : 'scale-y-0 opacity-0'
                        }`}
                      />
                    )}
                    {c.render(row)}
                  </td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

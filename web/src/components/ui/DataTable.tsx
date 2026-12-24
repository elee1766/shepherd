import { useDebouncedValue } from '@mantine/hooks'
import {
  columnFilteringFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFns,
  globalFilteringFeature,
  rowPaginationFeature,
  rowSortingFeature,
  sortFns,
  tableFeatures,
  useTable,
  type ColumnDef,
  type RowData,
  type SortingState,
} from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Search } from 'lucide-react'
import React, { useEffect, useState } from 'react'

export const unifiTableFeatures = tableFeatures({
  rowSortingFeature,
  columnFilteringFeature,
  globalFilteringFeature,
  rowPaginationFeature,
  sortedRowModel: createSortedRowModel(),
  filteredRowModel: createFilteredRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  sortFns,
  filterFns,
})

export type UniFiTableFeatures = typeof unifiTableFeatures
export type UniFiColumnDef<TData extends RowData> = ColumnDef<UniFiTableFeatures, TData, unknown>

export function DataTable<TData extends RowData>({
  data,
  columns,
  searchPlaceholder = 'Search...',
  showSearch = true,
  pageSize = 25,
  emptyText = 'No records found',
  toolbarRight,
  onRowClick,
  getRowActive,
}: {
  data: TData[]
  columns: UniFiColumnDef<TData>[]
  searchPlaceholder?: string
  showSearch?: boolean
  pageSize?: number
  emptyText?: string
  toolbarRight?: React.ReactNode
  onRowClick?: (row: TData) => void
  getRowActive?: (row: TData) => boolean
}) {
  const [sorting, setSorting] = useState<SortingState>([])
  const [searchInput, setSearchInput] = useState('')
  const [globalFilter] = useDebouncedValue(searchInput, 150)
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize })

  const table = useTable<UniFiTableFeatures, TData>({
    features: unifiTableFeatures,
    data,
    columns,
    autoResetPageIndex: false,
    state: {
      sorting,
      globalFilter,
      pagination,
    },
    onSortingChange: setSorting,
    onPaginationChange: setPagination,
  })

  const rows = table.getRowModel().rows
  const totalFiltered = table.getFilteredRowModel().rows.length
  const pageCount = table.getPageCount()

  useEffect(() => {
    if (pageCount === 0) {
      if (pagination.pageIndex !== 0) {
        table.setPageIndex(0)
      }
    } else if (pagination.pageIndex >= pageCount) {
      table.setPageIndex(pageCount - 1)
    }
  }, [table, pageCount, pagination.pageIndex])

  return (
    <div className="space-y-3">
      {(showSearch || toolbarRight) && (
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {showSearch ? (
            <div className="relative w-full sm:w-72">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted" />
              <input
                value={searchInput}
                onChange={(e) => {
                  setSearchInput(e.target.value)
                  setPagination((p) => ({ ...p, pageIndex: 0 }))
                }}
                placeholder={searchPlaceholder}
                className="input-field py-1.5 pl-8 text-xs"
              />
            </div>
          ) : (
            <div />
          )}
          {toolbarRight && <div className="flex flex-wrap items-center gap-2">{toolbarRight}</div>}
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border border-line bg-surface">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="border-b border-line bg-surface-subtle/60">
                {hg.headers.map((header) => {
                  const canSort = header.column.getCanSort()
                  const sorted = header.column.getIsSorted()
                  return (
                    <th
                      key={header.id}
                      onClick={canSort ? header.column.getToggleSortingHandler() : undefined}
                      className={`select-none px-3.5 py-2.5 text-[11px] font-semibold uppercase tracking-wider text-ink-muted ${
                        canSort ? 'cursor-pointer hover:text-ink' : ''
                      }`}
                    >
                      <span className="inline-flex items-center gap-1">
                        <table.FlexRender header={header} />
                        {canSort &&
                          (sorted === 'asc' ? (
                            <ArrowUp className="h-3 w-3 text-accent" />
                          ) : sorted === 'desc' ? (
                            <ArrowDown className="h-3 w-3 text-accent" />
                          ) : (
                            <ArrowUpDown className="h-3 w-3 opacity-35" />
                          ))}
                      </span>
                    </th>
                  )
                })}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-line">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="px-4 py-10 text-center text-xs text-ink-muted">
                  {emptyText}
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const active = getRowActive ? getRowActive(row.original) : false
                return (
                  <tr
                    key={row.id}
                    onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                    className={`transition-colors ${
                      onRowClick ? 'cursor-pointer' : ''
                    } ${active ? 'bg-accent-soft' : 'hover:bg-surface-hover'}`}
                  >
                    {row.getAllCells().map((cell) => (
                      <td key={cell.id} className="px-3.5 py-2.5 align-middle text-ink">
                        <table.FlexRender cell={cell} />
                      </td>
                    ))}
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>

      {pageCount > 1 && (
        <div className="flex items-center justify-between text-[11px] text-ink-muted tabular-nums">
          <span>
            Showing {pagination.pageIndex * pagination.pageSize + 1}–
            {Math.min((pagination.pageIndex + 1) * pagination.pageSize, totalFiltered)} of {totalFiltered}
          </span>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => table.previousPage()}
              disabled={!table.getCanPreviousPage()}
              className="btn-secondary px-2 py-1 text-xs"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
            </button>
            <span className="px-2 font-medium text-ink">
              {pagination.pageIndex + 1} / {pageCount}
            </span>
            <button
              type="button"
              onClick={() => table.nextPage()}
              disabled={!table.getCanNextPage()}
              className="btn-secondary px-2 py-1 text-xs"
            >
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

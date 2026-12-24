import { useState, type ReactNode } from "react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp } from "lucide-react";
import s from "./ds.module.css";

/**
 * Sortable table on TanStack Table. Put `meta: { numeric: true }` on a column to right-align it.
 * Cell values are cached per row until `data` changes: join any extra data into the rows instead of
 * reading it from outside state in an accessorFn.
 */
export function DataTable<T>(props: {
  data: T[];
  columns: ColumnDef<T, any>[];
  empty?: ReactNode;
  onRowClick?: (row: T) => void;
  initialSort?: SortingState;
}) {
  const [sorting, setSorting] = useState<SortingState>(props.initialSort ?? []);
  const table = useReactTable({
    data: props.data,
    columns: props.columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });
  const numeric = (meta: unknown) => (meta as { numeric?: boolean } | undefined)?.numeric;
  return (
    <div className={s.tableWrap}>
      <table className={s.table}>
        <thead>
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id}>
              {hg.headers.map((h) => {
                const can = h.column.getCanSort();
                const dir = h.column.getIsSorted();
                return (
                  <th
                    key={h.id}
                    className={[can ? s.sortable : "", numeric(h.column.columnDef.meta) ? s.num : ""].join(" ")}
                    onClick={can ? h.column.getToggleSortingHandler() : undefined}
                    aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : undefined}
                  >
                    {flexRender(h.column.columnDef.header, h.getContext())}
                    {dir === "asc" && <ArrowUp size={11} style={{ marginLeft: 4, verticalAlign: -1 }} />}
                    {dir === "desc" && <ArrowDown size={11} style={{ marginLeft: 4, verticalAlign: -1 }} />}
                  </th>
                );
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr
              key={row.id}
              className={props.onRowClick ? s.clickable : undefined}
              onClick={props.onRowClick ? () => props.onRowClick!(row.original) : undefined}
            >
              {row.getVisibleCells().map((cell) => (
                <td key={cell.id} className={numeric(cell.column.columnDef.meta) ? s.num : undefined}>
                  {flexRender(cell.column.columnDef.cell, cell.getContext())}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {table.getRowModel().rows.length === 0 && props.empty}
    </div>
  );
}

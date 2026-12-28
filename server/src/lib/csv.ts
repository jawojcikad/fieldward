/** Minimal RFC 4180 CSV writer with spreadsheet formula-injection neutralization. */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return ''
  let text = Array.isArray(value) ? value.join(' | ') : String(value)
  const trimmed = text.trimStart()
  // Neutralize spreadsheet formula triggers (`=`, `+`, `-`, `@`, tab/CR/LF),
  // exempting ONLY strict pure numbers (e.g. `-42`, `-3.14`).
  const isPureNumber = /^-?\d+(?:\.\d+)?$/.test(text)
  if (!isPureNumber && (/^[=+\-@\t\r\n]/.test(text) || /^[=+\-@]/.test(trimmed))) {
    text = `'${text}`
  }
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

export function toCsv<T extends Record<string, unknown>>(
  rows: T[],
  columns: { key: keyof T & string; label: string }[],
): string {
  const header = columns.map((column) => csvCell(column.label)).join(',')
  const body = rows.map((row) => columns.map((column) => csvCell(row[column.key])).join(','))
  // BOM keeps Excel happy with UTF-8 content.
  return ['﻿' + header, ...body].join('\r\n')
}

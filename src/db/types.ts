/**
 * Minimal structural SQL contracts so the worker runs on any Web-Standard
 * edge runtime with a SQLite-compatible database binding.
 */
export interface SqlStatementLike {
  bind(...values: unknown[]): SqlStatementLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results?: T[] }>;
  run(): Promise<{ meta?: { changes?: number; last_row_id?: number } }>;
}

export interface SqlDatabaseLike {
  prepare(query: string): SqlStatementLike;
  batch<T = unknown>(statements: SqlStatementLike[]): Promise<T[]>;
}

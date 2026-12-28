// The part of `pg` that Postry uses; the package ships no types.
declare module 'pg' {
  export interface QueryResult { rows: any[]; rowCount: number | null }
  export interface Queryable { query(text: string, values?: unknown[]): Promise<QueryResult> }
  export interface PoolClient extends Queryable { release(): void; on(event: 'error', listener: () => void): this }
  export class Pool implements Queryable {
    constructor(config?: { connectionString?: string; max?: number; application_name?: string });
    query(text: string, values?: unknown[]): Promise<QueryResult>;
    connect(): Promise<PoolClient>;
    on(event: 'error', listener: () => void): this;
    on(event: 'connect', listener: (client: PoolClient) => void): this;
    removeListener(event: 'error', listener: () => void): this;
    end(): Promise<void>;
  }
}

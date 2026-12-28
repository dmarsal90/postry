export interface ObjectRef { tenantId: string; projectId: string; key: string }

export declare class S3ObjectStore {
  constructor(options: { endpoint: string; region?: string; bucket: string; accessKeyId: string; secretAccessKey: string; fetchImpl?: typeof fetch; clock?: () => Date });
  put(object: ObjectRef, body: Buffer | string, options?: { contentType?: string }): Promise<{ key: string; etag: string | null }>;
  get(object: ObjectRef): Promise<{ key: string; body: Buffer; contentType: string | null }>;
  delete(object: ObjectRef): Promise<boolean>;
}

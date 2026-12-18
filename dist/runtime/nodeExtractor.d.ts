export interface NodeAvPayload {
    tensors: {
        code: string;
        runtime?: string;
    };
    meta?: {
        entrypoint?: string;
    };
}
export declare function runNodeAv(payload: NodeAvPayload, requestPath?: string, signal?: AbortSignal): Promise<{
    status: number;
    body: string;
}>;

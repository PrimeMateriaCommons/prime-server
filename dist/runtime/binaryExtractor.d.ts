export interface ToolchainAvPayload {
    tensors: {
        binary_base64: string;
        type: string;
    };
    meta: {
        package: string;
    };
}
export declare function runToolchainAv(avArtifact: ToolchainAvPayload, args: string[]): Promise<string>;

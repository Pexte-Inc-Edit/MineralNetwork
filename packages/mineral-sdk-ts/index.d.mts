export interface SiteFile {
  path: string;
  size: number;
  mimeType: string;
  hash: string;
}

export interface SiteManifest {
  protocolVersion: 1;
  networkId: string;
  siteId: string;
  address: string;
  ownerId: string;
  ownerPublicKey: string;
  version: number;
  previousRootHash: string | null;
  entryPoint: string;
  files: SiteFile[];
  redistribution: boolean;
  license: string;
  createdAt: string;
}

export interface SiteSubmission {
  manifest: SiteManifest;
  ownerSignature: string;
}

export interface SiteRecord extends SiteSubmission {
  rootHash: string;
  issuedAt: string;
  expiresAt: string;
  signature: string;
  unpublished?: true;
}

export interface NodeRegistration {
  protocolVersion: 1;
  networkId: string;
  nodeId: string;
  publicKey: string;
  wireguardPublicKey: string | null;
  endpoint: string | null;
  vpnEndpoint?: string | null;
  createdAt: string;
}

export interface NodeLease extends Omit<NodeRegistration, 'createdAt' | 'vpnEndpoint'> {
  vpnEndpoint: string | null;
  ipv4: string | null;
  ipv6: string | null;
  tier: 2 | 3;
  status: 'active' | 'revoked';
  issuedAt: string;
  expiresAt: string;
  signature: string;
}

export interface ManifestInput {
  networkId: string;
  address: string;
  ownerPublicKey: string;
  files: Array<Pick<SiteFile, 'path' | 'mimeType'> & { bytes: Uint8Array }>;
  version?: number;
  previousRootHash?: string | null;
  entryPoint?: string;
  redistribution?: boolean;
  license?: string;
  createdAt?: string;
}

export interface ClientOptions {
  origin: string;
  networkId: string;
  rootPublicKey: string;
  token?: string;
}

export interface SyncResult {
  at: string;
  replicated: number;
  failed: number;
  peers: number;
}

export class MineralApiError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}

export function createManifest(input: ManifestInput): Promise<SiteManifest>;
export function signManifest(manifest: SiteManifest, privateKey: CryptoKey | string): Promise<SiteSubmission>;

export class MineralClient {
  constructor(options: ClientOptions);
  health(): Promise<{ status: string; networkId?: string; protocolVersion?: number }>;
  getServerLease(): Promise<NodeLease>;
  getNode(nodeId: string): Promise<NodeLease>;
  registerNode(registration: NodeRegistration, privateKey: CryptoKey | string): Promise<NodeLease>;
  resolve(address: string): Promise<SiteRecord>;
  site(siteId: string): Promise<SiteRecord>;
  inventory(after?: string): Promise<{ records: SiteRecord[]; next: string | null }>;
  blob(hash: string, size: number): Promise<Uint8Array>;
  stage(hash: string, bytes: Uint8Array): Promise<void>;
  publish(submission: SiteSubmission): Promise<SiteRecord>;
  unpublish(record: SiteRecord, privateKey: CryptoKey | string): Promise<SiteRecord>;
  sync(): Promise<SyncResult>;
}

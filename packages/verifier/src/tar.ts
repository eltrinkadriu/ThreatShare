import { createPublicClient, http, parseAbi, type Address, type PublicClient } from 'viem';

/** Parsed `urn:tar:eip155.<chainId>:<contractAddress>` identifier. */
export interface TarId {
  raw: string;
  chainId: number;
  address: Address;
}

const TAR_ID_RE = /^urn:tar:eip155\.(\d+):(0x)?([0-9a-fA-F]{40})$/;

export function parseTarId(tarId: string): TarId {
  const m = TAR_ID_RE.exec(tarId.trim());
  if (!m) throw new Error(`Unsupported TAR id format: ${tarId}`);
  return { raw: tarId.trim(), chainId: Number(m[1]), address: `0x${m[3]!.toLowerCase()}` as Address };
}

/** Subset of the ITAR interface used for verification (from compellio/DCAP.Web contract source). */
export const TAR_ABI = parseAbi([
  'function getChecksum(uint256 version) view returns (bytes32)',
  'function totalVersions() view returns (uint256)',
  'function dataUri(uint256 version) view returns (string)',
  'function hasChecksum(bytes32 checksum) view returns (bool)',
  'function getVersion(bytes32 checksum) view returns (uint256)',
]);

export class TarChainReader {
  private readonly client: PublicClient;

  constructor(
    rpcUrl: string,
    private readonly expectedChainId: number,
    timeoutMs = 10_000,
  ) {
    this.client = createPublicClient({ transport: http(rpcUrl, { timeout: timeoutMs, retryCount: 1 }) });
  }

  async chainId(): Promise<number> {
    return this.client.getChainId();
  }

  /** Throws if the TAR lives on a different chain than the configured RPC. */
  async assertChain(tar: TarId): Promise<void> {
    if (tar.chainId !== this.expectedChainId) {
      throw new Error(`TAR is on chain ${tar.chainId}, configured chain is ${this.expectedChainId}`);
    }
    const actual = await this.chainId();
    if (actual !== tar.chainId) throw new Error(`RPC reports chain ${actual}, TAR expects ${tar.chainId}`);
  }

  async hasCode(tar: TarId): Promise<boolean> {
    const code = await this.client.getCode({ address: tar.address });
    return code !== undefined && code !== '0x';
  }

  async totalVersions(tar: TarId): Promise<bigint> {
    return this.client.readContract({ address: tar.address, abi: TAR_ABI, functionName: 'totalVersions' });
  }

  /**
   * Checksum for a Registry API version number (1-based).
   * Observed on DCAP.Web's TAR contract: on-chain versions are 0-based, so registry
   * version N is stored at contract index N-1 (confirmed by scripts/bcbcti-smoke.ts for v1 and v2).
   */
  async getChecksumForRegistryVersion(tar: TarId, registryVersion: number): Promise<string> {
    if (!Number.isInteger(registryVersion) || registryVersion < 1) throw new RangeError('registry version must be ≥ 1');
    return this.getChecksum(tar, registryVersion - 1);
  }

  /** Raw contract call by 0-based on-chain index. */
  async getChecksum(tar: TarId, version: number | bigint): Promise<string> {
    return this.client.readContract({
      address: tar.address,
      abi: TAR_ABI,
      functionName: 'getChecksum',
      args: [BigInt(version)],
    });
  }

  async getVersionOfChecksum(tar: TarId, checksumHex: string): Promise<bigint | undefined> {
    const checksum = `0x${checksumHex.replace(/^0x/i, '')}` as `0x${string}`;
    const has = await this.client.readContract({
      address: tar.address,
      abi: TAR_ABI,
      functionName: 'hasChecksum',
      args: [checksum],
    });
    if (!has) return undefined;
    return this.client.readContract({ address: tar.address, abi: TAR_ABI, functionName: 'getVersion', args: [checksum] });
  }
}

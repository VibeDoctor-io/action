import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type ToolName = 'gitleaks' | 'trivy';
export type Arch = 'x64' | 'arm64';

interface Asset {
  file: string;
  sha256: string;
}

export interface ToolRelease {
  version: string;
  base: string;
  assets: Record<Arch, Asset>;
}

/** The versions VibeDoctor's server runs; SHA-256 from each release's checksums file. */
export const TOOLS: Record<ToolName, ToolRelease> = {
  gitleaks: {
    version: '8.30.1',
    base: 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/',
    assets: {
      x64: { file: 'gitleaks_8.30.1_linux_x64.tar.gz', sha256: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' },
      arm64: { file: 'gitleaks_8.30.1_linux_arm64.tar.gz', sha256: 'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080' },
    },
  },
  trivy: {
    version: '0.77.0',
    base: 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/',
    assets: {
      x64: { file: 'trivy_0.77.0_Linux-64bit.tar.gz', sha256: 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' },
      arm64: { file: 'trivy_0.77.0_Linux-ARM64.tar.gz', sha256: 'fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595' },
    },
  },
};

const DOWNLOAD_TIMEOUT_MS = 120_000;

export function runnerArch(platform: string = process.platform, arch: string = process.arch): Arch | null {
  if (platform !== 'linux') return null;
  return arch === 'x64' || arch === 'arm64' ? arch : null;
}

export class ChecksumMismatch extends Error {}

export function installTool(name: ToolName, arch: Arch, dir: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  return installRelease(name, TOOLS[name], arch, dir, fetchImpl);
}

/** Refuses a download whose SHA-256 differs, and unpacks only the tool's binary. */
export async function installRelease(name: ToolName, release: ToolRelease, arch: Arch, dir: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  const { version, base, assets } = release;
  const asset = assets[arch];
  const response = await fetchImpl(base + asset.file, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  if (!response.ok) throw new Error(`${name} ${version} download failed (HTTP ${response.status})`);
  const bytes = Buffer.from(await response.arrayBuffer());
  if (crypto.createHash('sha256').update(bytes).digest('hex') !== asset.sha256) {
    throw new ChecksumMismatch(`${name} ${version} download does not match its published checksum, so it was not run`);
  }
  const archive = path.join(dir, asset.file);
  await fs.promises.writeFile(archive, bytes);
  try {
    await execFileAsync('tar', ['-xzf', archive, '-C', dir, name]);
  } finally {
    fs.rmSync(archive, { force: true });
  }
  return path.join(dir, name);
}

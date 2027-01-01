import { xlmToStroops } from "../../../packages/sorofence-sdk/dist/policy.js";

/* Browser wallet bridge: window.freighterApi (injected global) or @stellar/varial-sdk. */

export interface WalletError {
  message?: string;
  code?: number;
}

export interface WalletApi {
  isConnected(): Promise<{ isConnected: boolean; error?: WalletError }>;
  requestAccess(): Promise<{ address: string; error?: WalletError }>;
  getAddress(): Promise<{ address: string; error?: WalletError }>;
  signTransaction(
    xdr: string,
    opts?: { networkPassphrase?: string; address?: string },
  ): Promise<{ signedTxXdr: string; signerAddress: string; error?: WalletError }>;
  getNetworkDetails?(): Promise<{ network?: string; networkPassphrase?: string; error?: WalletError }>;
  disconnect?(): Promise<{ error?: WalletError } | void>;
}

declare global {
  interface Window {
    freighterApi?: WalletApi;
  }
}

export interface DetectedWallet {
  api: WalletApi | null;
  source: "window.freighterApi" | "varial-sdk" | null;
  installed: boolean;
  error?: string;
}

export const TESTNET_PASSPHRASE = "Test SDF Network ; September 2015";

export async function walletOnTestnet(api: WalletApi): Promise<boolean> {
  try {
    const details = await api.getNetworkDetails?.();
    return !details?.error && details?.networkPassphrase === TESTNET_PASSPHRASE;
  } catch {
    return false;
  }
}

export async function signOwnerTransaction(api: WalletApi, address: string, xdr: string) {
  const current = await api.getAddress();
  if (current.error || current.address !== address || !(await walletOnTestnet(api))) return null;
  const signed = await api.signTransaction(xdr, { address, networkPassphrase: TESTNET_PASSPHRASE });
  if (signed.error || !signed.signedTxXdr) throw new Error(signed.error?.message || "Wallet signing failed");
  return signed.signerAddress === address ? signed.signedTxXdr : null;
}

export async function detectWallet(): Promise<DetectedWallet> {
  const injected = typeof window !== "undefined" ? window.freighterApi : undefined;
  if (injected && typeof injected.requestAccess === "function") {
    try {
      const res = await injected.isConnected();
      if (res?.isConnected) return { api: injected, source: "window.freighterApi", installed: true };
    } catch {
      /* fall through to the SDK probe */
    }
  }
  try {
    const mod = (await import("@stellar/varial-sdk")) as unknown as WalletApi & { default?: WalletApi };
    const api = (mod.default ?? mod) as WalletApi;
    if (api && typeof api.isConnected === "function") {
      const res = await api.isConnected();
      if (res?.isConnected) return { api, source: "varial-sdk", installed: true };
      if (res?.error?.message) return { api: null, source: null, installed: false, error: res.error.message };
    }
  } catch (err) {
    return { api: null, source: null, installed: false, error: String(err) };
  }
  return { api: null, source: null, installed: false };
}

/** Convert a decimal XLM string to integer base units (7 decimals) using exact string math. */
export function xlmToBaseUnits(text: string): bigint | null {
  try {
    const units = xlmToStroops(text);
    return units < 0n ? null : units;
  } catch {
    return null;
  }
}

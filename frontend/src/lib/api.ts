// Small fetch wrapper. The session token lives in sessionStorage, so every
// browser tab has its own login: Alice, Bob and Mallory can sit in three tabs.

const TOKEN_KEY = 'session-token';

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // storage unavailable: the login lasts until the page is reloaded
  }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? `request failed (${res.status})`);
  return data as T;
}

// ------------------------------------------------------------------ types --
export type Role = 'sender' | 'receiver' | 'attacker';
export type User = {username: string; role: Role; key: {fingerprint: string; created_at: number} | null};
export type Status = 'ACCEPTED' | 'REJECTED' | null;

export type SentMessage = {
  id: number; msg_id: string; receiver: string; message: string; hash: string; signature: string;
  sent_at: number; state: 'held' | 'delivered'; status: Status; reason: string | null;
};

export type InboxMessage = {
  id: number; msg_id: string; sender: string; receiver: string; message: string; signature: string;
  sent_at: number; delivered_at: number; status: Status; reason: string; received_hash: string;
  key_fingerprint: string | null;
};

export type Packet = {
  id: number; msg_id: string; sender: string; receiver: string; message: string; signature: string;
  sent_at: number; state: 'held' | 'delivered'; captured: number; attack: 'none' | 'tamper' | 'replay';
  original_message: string | null; replay_of: number | null; delivered_at: number | null;
  status: Status; reason: string | null; received_hash: string | null; key_fingerprint: string | null;
};

export type HistoryRow = {
  id: number; msg_id: string; sender: string; receiver: string; sent_at: number; delivered_at: number | null;
  state: 'held' | 'delivered'; hash: string; status: Status; reason: string | null;
  attack: 'none' | 'tamper' | 'replay'; captured: boolean; replay_of: number | null;
};

export type NetworkMode = 'off' | 'passive' | 'intercept';
export type Network = {mode: NetworkMode; set_by: string | null; updated_at: number};

export type SecurityEvent = {
  id: number; created_at: number; type: string; actor: string | null; target: string | null;
  packet_id: number | null; detail: string | null;
};

export type Stats = {
  counts: Record<'transmitted' | 'accepted' | 'rejected' | 'held' | 'tamper' | 'tamper_detected' | 'replay'
    | 'replay_detected' | 'impersonation' | 'eavesdrop' | 'users', number>;
  timeline: {minute: number; accepted: number; rejected: number; attacks: number}[];
};

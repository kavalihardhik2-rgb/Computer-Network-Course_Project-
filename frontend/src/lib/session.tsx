// Who is logged in on this tab, plus the register / login / key flows.
import {createContext, useCallback, useContext, useEffect, useState, type ReactNode} from 'react';
import {api, ApiError, getToken, setToken, type Role, type User} from './api';
import * as c from './crypto';

type Challenge = {nonce: string; username: string; expires_in: number};
type AuthResult = {token: string; user: User};

type SessionValue = {
  user: User | null;
  isLoading: boolean;
  register: (username: string, role: Role) => Promise<User>;
  login: (username: string) => Promise<User>;
  logout: () => Promise<void>;
  replaceKey: () => Promise<User>;
  revokeKey: () => Promise<void>;
};

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({children}: {children: ReactNode}) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(Boolean(getToken()));

  useEffect(() => {
    if (!getToken()) return;
    api<{user: User}>('GET', '/api/auth/me')
      .then(r => setUser(r.user))
      .catch(() => setToken(null))
      .finally(() => setIsLoading(false));
  }, []);

  const register = useCallback(async (username: string, role: Role) => {
    // 1. New key pair in this browser. 2. Ask for a challenge for this public key.
    // 3. Sign REGISTER|user|nonce with the new private key: proof we hold it.
    const keys = await c.generateKeyPair();
    const ch = await api<Challenge>('POST', '/api/auth/challenge',
      {purpose: 'register', username, role, public_key: keys.publicPem});
    const signature = await c.sign(keys.privateKey, c.registerPayload(ch.username, ch.nonce));
    const res = await api<AuthResult>('POST', '/api/auth/register',
      {username: ch.username, nonce: ch.nonce, signature});
    await c.saveKey({username: ch.username, ...keys, createdAt: Date.now()});
    setToken(res.token);
    setUser(res.user);
    return res.user;
  }, []);

  const login = useCallback(async (username: string) => {
    const name = username.trim().toLowerCase();
    const stored = await c.loadKey(name);
    if (!stored) throw new ApiError(0, `There is no private key for "${name}" in this browser.`);
    const ch = await api<Challenge>('POST', '/api/auth/challenge', {purpose: 'login', username: name});
    const signature = await c.sign(stored.privateKey, c.authPayload(ch.username, ch.nonce));
    const res = await api<AuthResult>('POST', '/api/auth/login', {username: ch.username, nonce: ch.nonce, signature});
    setToken(res.token);
    setUser(res.user);
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    await api('POST', '/api/auth/logout').catch(() => undefined);
    setToken(null);
    setUser(null);
  }, []);

  const replaceKey = useCallback(async () => {
    if (!user) throw new Error('not logged in');
    const keys = await c.generateKeyPair();
    const ch = await api<Challenge>('POST', '/api/auth/challenge', {purpose: 'rotate', public_key: keys.publicPem});
    const signature = await c.sign(keys.privateKey, c.rotatePayload(user.username, ch.nonce));
    const res = await api<{user: User}>('POST', '/api/keys/rotate', {nonce: ch.nonce, signature});
    await c.saveKey({username: user.username, ...keys, createdAt: Date.now()});
    setUser(res.user);
    return res.user;
  }, [user]);

  const revokeKey = useCallback(async () => {
    if (!user) return;
    await api('POST', '/api/keys/revoke');
    await c.deleteKey(user.username);
    setToken(null);
    setUser(null);
  }, [user]);

  return (
    <SessionContext.Provider value={{user, isLoading, register, login, logout, replaceKey, revokeKey}}>
      {children}
    </SessionContext.Provider>
  );
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error('useSession outside SessionProvider');
  return value;
}

export const ROLE_INFO: Record<Role, {persona: string; title: string; home: string}> = {
  sender: {persona: 'Alice', title: 'Sender', home: '/app/send'},
  receiver: {persona: 'Bob', title: 'Receiver', home: '/app/inbox'},
  attacker: {persona: 'Mallory', title: 'Attacker', home: '/app/attack'},
};

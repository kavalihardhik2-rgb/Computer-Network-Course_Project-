// Sign in and register. Started from the Astryx `login-card` template.
// There are no passwords: the browser signs a one-time challenge with the user's private key.
import {useEffect, useState, type CSSProperties} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Center} from '@astryxdesign/core/Center';
import {Icon} from '@astryxdesign/core/Icon';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {Selector} from '@astryxdesign/core/Selector';
import {Tab, TabList} from '@astryxdesign/core/TabList';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Token} from '@astryxdesign/core/Token';
import {ShieldCheckIcon} from '@heroicons/react/24/outline';
import type {Role} from '../lib/api';
import {listKeyUsers} from '../lib/crypto';
import {navigate} from '../lib/router';
import {ROLE_INFO, useSession} from '../lib/session';

const pageStyle: CSSProperties = {minHeight: '100dvh', backgroundColor: 'var(--color-background-body)'};
const contentStyle: CSSProperties = {width: '100%', maxWidth: 440};

const ROLE_OPTIONS = [
  {value: 'sender', label: 'Sender (Alice)', description: 'Signs and sends messages'},
  {value: 'receiver', label: 'Receiver (Bob)', description: 'Receives and verifies messages'},
  {value: 'attacker', label: 'Attacker (Mallory)', description: 'Attacks the network in the lab'},
];

export function Auth({initialTab}: {initialTab: 'login' | 'register'}) {
  const {login, register} = useSession();
  const [tab, setTab] = useState(initialTab);
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<Role>('sender');
  const [error, setError] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  const [localUsers, setLocalUsers] = useState<string[]>([]);
  const secure = window.isSecureContext && Boolean(window.crypto?.subtle);

  useEffect(() => {
    listKeyUsers().then(setLocalUsers).catch(() => setLocalUsers([]));
  }, []);

  const switchTab = (t: string) => {
    setTab(t as 'login' | 'register');
    setError(null);
    navigate(t === 'register' ? '/register' : '/login', true);
  };

  const submit = async () => {
    setError(null);
    setIsBusy(true);
    try {
      const user = tab === 'login' ? await login(username) : await register(username.trim().toLowerCase(), role);
      navigate(ROLE_INFO[user.role].home);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setIsBusy(false);
    }
  };

  return (
    <Center role="main" axis="both" padding={6} style={pageStyle}>
      <VStack gap={4} hAlign="center" style={contentStyle}>
        <VStack gap={2} hAlign="center">
          <Icon icon={ShieldCheckIcon} size="lg" color="accent" />
          <Link href="/" color="primary" weight="bold">Digital Signature Authentication</Link>
        </VStack>

        <Card padding={8} width="100%">
          <VStack gap={5} hAlign="stretch">
            <TabList value={tab} onChange={switchTab} layout="fill">
              <Tab value="login" label="Sign in" />
              <Tab value="register" label="Register" />
            </TabList>

            <VStack gap={1}>
              <Heading level={2} accessibilityLevel={1}>
                {tab === 'login' ? 'Sign in with your key' : 'Create an account'}
              </Heading>
              <Text type="body" color="secondary" size="sm">
                {tab === 'login'
                  ? 'The server sends a one-time challenge. Your browser signs it with your private key, which never leaves this device.'
                  : 'Your browser makes a 2048-bit RSA key pair. Only the public key is sent, and you prove you own it by signing a challenge.'}
              </Text>
            </VStack>

            {!secure && (
              <Banner status="error" title="Open this site on https:// or http://localhost"
                description="Browsers only allow WebCrypto signing in a secure context." />
            )}

            <VStack gap={3}>
              <TextInput label="Username" value={username} placeholder={tab === 'login' ? 'alice' : 'e.g. alice'}
                description={tab === 'register' ? '3 to 20 characters: a-z, 0-9 or _' : undefined}
                onChange={v => {
                  setUsername(v);
                  setError(null);
                }}
                onEnter={submit} autoComplete="username" autoCapitalize="none" size="lg"
                status={error ? {type: 'error', message: error} : undefined} />
              {tab === 'register' && (
                <Selector label="Role" value={role} options={ROLE_OPTIONS} onChange={v => setRole((v ?? 'sender') as Role)} size="lg" />
              )}
              {tab === 'login' && localUsers.length > 0 && (
                <VStack gap={1}>
                  <Text type="supporting" color="secondary">Keys saved in this browser</Text>
                  <HStack gap={1} wrap="wrap">
                    {localUsers.map(u => <Token key={u} label={u} onClick={() => setUsername(u)} />)}
                  </HStack>
                </VStack>
              )}
            </VStack>

            <Button label={tab === 'login' ? 'Sign challenge and sign in' : 'Generate key and register'}
              variant="primary" size="lg" isLoading={isBusy} isDisabled={!username.trim() || !secure} onClick={submit} />
          </VStack>
        </Card>

        <Text type="supporting" color="secondary" justify="center">
          Keys are stored in this browser only. Clearing site data removes them, and the account can then no longer sign in.
        </Text>
      </VStack>
    </Center>
  );
}

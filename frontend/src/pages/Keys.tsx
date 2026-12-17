// Key management: fingerprint, history, replacement and revocation.
import {useEffect, useState} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Badge} from '@astryxdesign/core/Badge';
import {fingerprint, loadKey} from '../lib/crypto';
import {navigate} from '../lib/router';
import {ROLE_INFO, useSession} from '../lib/session';
import {usePoll} from '../lib/usePoll';
import {Page, ms} from '../components/common';

type KeyRow = {fingerprint: string; status: 'active' | 'replaced' | 'revoked'; created_at: number; ended_at: number | null};

export function Keys() {
  const {user, replaceKey, revokeKey} = useSession();
  const keys = usePoll<{keys: KeyRow[]}>('/api/keys', 10000);
  const [local, setLocal] = useState<{fingerprint: string; extractable: boolean} | null | undefined>(undefined);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ok: boolean; text: string} | null>(null);
  const [isRevokeOpen, setIsRevokeOpen] = useState(false);
  const me = user!;

  useEffect(() => {
    loadKey(me.username).then(async k => {
      setLocal(k ? {fingerprint: await fingerprint(k.publicPem), extractable: k.privateKey.extractable} : null);
    });
  }, [me.username, me.key?.fingerprint]);

  const replace = async () => {
    setBusy('replace');
    setMessage(null);
    try {
      await replaceKey();
      keys.reload();
      setMessage({ok: true, text: 'New key registered. The old public key no longer verifies anything.'});
    } catch (e) {
      setMessage({ok: false, text: (e as Error).message});
    } finally {
      setBusy(null);
    }
  };

  const revoke = async () => {
    setBusy('revoke');
    try {
      await revokeKey();
      navigate('/login');
    } catch (e) {
      setMessage({ok: false, text: (e as Error).message});
      setBusy(null);
      setIsRevokeOpen(false);
    }
  };

  const columns: TableColumn<KeyRow>[] = [
    {key: 'status', header: 'Status', width: pixel(110), renderCell: k => (
      <Badge variant={k.status === 'active' ? 'success' : k.status === 'revoked' ? 'error' : 'neutral'} label={k.status} />
    )},
    {key: 'fingerprint', header: 'Fingerprint (SHA-256)', width: proportional(2), renderCell: k => <Text type="code" wordBreak="break-all">{k.fingerprint}</Text>},
    {key: 'created_at', header: 'Created', width: pixel(170), renderCell: k => <Timestamp value={ms(k.created_at)} format="date_time" />},
    {key: 'ended_at', header: 'Ended', width: pixel(170), renderCell: k => k.ended_at ? <Timestamp value={ms(k.ended_at)} format="date_time" /> : '–'},
  ];

  const matches = local && me.key && local.fingerprint === me.key.fingerprint;

  return (
    <Page title="My keys" description={`${me.username} · ${ROLE_INFO[me.role].persona} (${ROLE_INFO[me.role].title})`}>
      <VStack gap={6}>
        <Card padding={5}>
          <VStack gap={4}>
            <Heading level={2}>Active key</Heading>
            <MetadataList>
              <MetadataListItem label="Algorithm">RSA-PSS, 2048-bit, SHA-256</MetadataListItem>
              <MetadataListItem label="Registered fingerprint">
                <Text type="code" wordBreak="break-all">{me.key?.fingerprint ?? 'none'}</Text>
              </MetadataListItem>
              <MetadataListItem label="Created">{me.key ? <Timestamp value={ms(me.key.created_at)} format="date_time" /> : '–'}</MetadataListItem>
              <MetadataListItem label="Private key in this browser">
                {local === undefined ? 'checking…' : local === null ? 'not found' : matches ? 'present, matches the registered key' : 'present, but does not match'}
              </MetadataListItem>
              <MetadataListItem label="Private key exportable">
                {local ? (local.extractable ? 'yes' : 'no: the browser refuses to reveal it, even to this page') : '–'}
              </MetadataListItem>
            </MetadataList>
            {message && <Banner status={message.ok ? 'success' : 'error'} title={message.ok ? 'Done' : 'Failed'} description={message.text} />}
            <HStack gap={2} wrap="wrap">
              <Button label="Replace key" variant="secondary" isLoading={busy === 'replace'} onClick={replace} />
              <Button label="Revoke key" variant="destructive" onClick={() => setIsRevokeOpen(true)} />
            </HStack>
            <Text type="supporting" color="secondary">
              Replacing makes a new key pair here and registers it after the new key signs a challenge.
              Revoking is for a lost or stolen key: the account is locked and cannot sign in again.
            </Text>
          </VStack>
        </Card>

        <VStack gap={3}>
          <Heading level={2}>Key history</Heading>
          <Table<KeyRow> data={keys.data?.keys ?? []} columns={columns} idKey="fingerprint" />
        </VStack>
      </VStack>

      <AlertDialog isOpen={isRevokeOpen} onOpenChange={setIsRevokeOpen} title="Revoke this key?"
        description="Messages signed with it will be rejected, you will be signed out, and this account cannot sign in again."
        actionLabel="Revoke key" isActionLoading={busy === 'revoke'} onAction={revoke} />
    </Page>
  );
}

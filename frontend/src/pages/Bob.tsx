// Bob: every packet addressed to him, the server's verdict, and a second
// verification run in his own browser with the sender's registered public key.
import {useMemo, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Code} from '@astryxdesign/core/Code';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {api, type InboxMessage, type Network} from '../lib/api';
import {dataPayload, fingerprint, sha256Hex, verify} from '../lib/crypto';
import {useSession} from '../lib/session';
import {usePoll} from '../lib/usePoll';
import {NetworkView} from '../components/NetworkView';
import {Mono, Page, StatusBadge, ms, short} from '../components/common';

type LocalCheck = {
  messageId: number;
  hash: string;
  signatureValid: boolean;
  keyFingerprint: string;
  sameKeyAsServer: boolean;
} | {messageId: number; error: string};

export function BobDashboard() {
  const {user} = useSession();
  const inbox = usePoll<{messages: InboxMessage[]}>('/api/messages/inbox');
  const network = usePoll<Network>('/api/network');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [check, setCheck] = useState<LocalCheck | null>(null);
  const [isChecking, setIsChecking] = useState(false);

  const messages = inbox.data?.messages ?? [];
  const selected = useMemo(() => messages.find(m => m.id === selectedId) ?? messages[0] ?? null, [messages, selectedId]);
  const accepted = messages.filter(m => m.status === 'ACCEPTED').length;

  const verifyHere = async (m: InboxMessage) => {
    setIsChecking(true);
    try {
      const key = await api<{public_key: string; fingerprint: string}>('GET', `/api/keys/${encodeURIComponent(m.sender)}`);
      const payload = dataPayload(m.sender, m.receiver, m.msg_id, m.message);
      const [hash, signatureValid, fp] = await Promise.all([
        sha256Hex(payload), verify(key.public_key, payload, m.signature), fingerprint(key.public_key)]);
      setCheck({messageId: m.id, hash, signatureValid, keyFingerprint: fp, sameKeyAsServer: fp === key.fingerprint});
    } catch (e) {
      setCheck({messageId: m.id, error: (e as Error).message});
    } finally {
      setIsChecking(false);
    }
  };

  const columns: TableColumn<InboxMessage>[] = [
    {key: 'delivered_at', header: 'Received', width: pixel(120), renderCell: m => <Timestamp value={ms(m.delivered_at)} format="relative_short" />},
    {key: 'sender', header: 'From', width: pixel(100)},
    {key: 'message', header: 'Message', width: proportional(2)},
    {key: 'status', header: 'Result', width: pixel(110), renderCell: m => <StatusBadge status={m.status} />},
    {key: 'reason', header: 'Reason', width: proportional(2), renderCell: m => <Text color="secondary">{m.reason}</Text>},
    {key: 'id', header: '', width: pixel(110), renderCell: m => (
      <Button label="View" size="sm" variant={m.id === selected?.id ? 'primary' : 'secondary'}
        onClick={() => {
          setSelectedId(m.id);
          setCheck(null);
        }} />
    )},
  ];

  const thisCheck = check && selected && check.messageId === selected.id ? check : null;

  return (
    <Page title="Inbox" description={`Signed in as ${user!.username}. ${accepted} of ${messages.length} messages accepted.`}>
      <VStack gap={6}>
        {messages.length === 0 ? (
          <EmptyState title="No messages yet" description="Messages a sender signs for you appear here with the result of the check." />
        ) : (
          <Grid columns={{minWidth: 380, max: 2}} gap={6}>
            <Card padding={5}>
              {selected && (
                <VStack gap={4}>
                  <Heading level={2}>Verification</Heading>
                  <Text>{selected.message}</Text>
                  <MetadataList>
                    <MetadataListItem label="From">{selected.sender}</MetadataListItem>
                    <MetadataListItem label="Message ID"><Code>{short(selected.msg_id, 16)}</Code></MetadataListItem>
                    <MetadataListItem label="Server result"><StatusBadge status={selected.status} /></MetadataListItem>
                    <MetadataListItem label="Reason">{selected.reason}</MetadataListItem>
                    <MetadataListItem label="Key used">
                      <Text type="code" wordBreak="break-all">{selected.key_fingerprint ? short(selected.key_fingerprint, 23) : 'none registered'}</Text>
                    </MetadataListItem>
                  </MetadataList>
                  <Mono title="SHA-256 of what arrived" value={selected.received_hash} />
                  <Mono title="Signature that arrived" value={selected.signature} />
                  <Button label="Verify again in this browser" variant="secondary" isLoading={isChecking}
                    onClick={() => verifyHere(selected)} />
                  {thisCheck && 'error' in thisCheck && (
                    <Banner status="warning" title="Could not verify here" description={thisCheck.error} />
                  )}
                  {thisCheck && !('error' in thisCheck) && (
                    <Banner status={thisCheck.signatureValid ? 'success' : 'error'}
                      title={thisCheck.signatureValid ? 'Signature is valid for this text' : 'Signature does NOT match this text'}
                      description={`Checked with ${selected.sender}'s registered public key (${short(thisCheck.keyFingerprint, 23)})`
                        + `${thisCheck.sameKeyAsServer ? '' : ', which differs from the key the server reported'}. `
                        + `Hash here: ${short(thisCheck.hash, 16)}. `
                        + (thisCheck.signatureValid && selected.status === 'REJECTED'
                          ? 'The signature is genuine, so this was rejected by the message ID check: a copy of a message already accepted.'
                          : '')} />
                  )}
                </VStack>
              )}
            </Card>
            <Card padding={5}>
              <VStack gap={4}>
                <Heading level={2}>Message journey</Heading>
                <NetworkView sender={selected?.sender ?? 'alice'} receiver={user!.username} mode={network.data?.mode ?? 'off'}
                  packet={selected ? {id: selected.id, state: 'delivered', status: selected.status, reason: selected.reason} : null} />
              </VStack>
            </Card>
          </Grid>
        )}
        <VStack gap={3}>
          <Heading level={2}>All received messages</Heading>
          <Table<InboxMessage> data={messages} columns={columns} idKey="id" hasHover />
        </VStack>
      </VStack>
    </Page>
  );
}

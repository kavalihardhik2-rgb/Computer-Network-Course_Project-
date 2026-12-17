// Alice: compose, hash, sign in the browser, send. Then follow Bob's answer.
import {useEffect, useMemo, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Grid} from '@astryxdesign/core/Grid';
import {VStack, HStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Selector} from '@astryxdesign/core/Selector';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextArea} from '@astryxdesign/core/TextArea';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Code} from '@astryxdesign/core/Code';
import {api, type Network, type SentMessage} from '../lib/api';
import {dataPayload, loadKey, randomHex, sha256Hex, sign} from '../lib/crypto';
import {useSession} from '../lib/session';
import {usePoll} from '../lib/usePoll';
import {NetworkView} from '../components/NetworkView';
import {Mono, Page, StatusBadge, ms, short} from '../components/common';

export function AliceDashboard() {
  const {user} = useSession();
  const me = user!.username;
  const receivers = usePoll<{receivers: {username: string; fingerprint: string | null}[]}>('/api/receivers', 5000);
  const sent = usePoll<{messages: SentMessage[]}>('/api/messages/sent');
  const network = usePoll<Network>('/api/network');

  const [receiver, setReceiver] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const [msgId, setMsgId] = useState(() => randomHex(16));
  const [hash, setHash] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const options = (receivers.data?.receivers ?? []).map(r => ({value: r.username, label: r.username}));
  useEffect(() => {
    if (!receiver && options.length) setReceiver(options[0].value);
  }, [receiver, options]);

  const payload = receiver && message ? dataPayload(me, receiver, msgId, message) : '';
  useEffect(() => {
    let live = true;
    if (payload) sha256Hex(payload).then(h => live && setHash(h));
    else setHash('');
    return () => {
      live = false;
    };
  }, [payload]);

  const send = async () => {
    if (!receiver || !message) return;
    setError(null);
    setIsSending(true);
    try {
      const key = await loadKey(me);
      if (!key) throw new Error('Your private key is not in this browser, so you cannot sign.');
      const signature = await sign(key.privateKey, payload);
      const res = await api<{packet: SentMessage}>('POST', '/api/messages', {receiver, msg_id: msgId, message, signature});
      setSelectedId(res.packet.id);
      setMessage('');
      setMsgId(randomHex(16)); // a fresh ID for the next message
      sent.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setIsSending(false);
    }
  };

  const messages = sent.data?.messages ?? [];
  const selected = useMemo(
    () => messages.find(m => m.id === selectedId) ?? messages[0] ?? null,
    [messages, selectedId],
  );

  const columns: TableColumn<SentMessage>[] = [
    {key: 'sent_at', header: 'Sent', width: pixel(120), renderCell: m => <Timestamp value={ms(m.sent_at)} format="relative_short" />},
    {key: 'receiver', header: 'To', width: pixel(100)},
    {key: 'message', header: 'Message', width: proportional(2)},
    {key: 'status', header: "Bob's answer", width: pixel(130), renderCell: m => <StatusBadge status={m.status} state={m.state} />},
    {key: 'reason', header: 'Reason', width: proportional(2), renderCell: m => <Text color="secondary">{m.reason ?? 'waiting for Bob'}</Text>},
    {key: 'id', header: '', width: pixel(110), renderCell: m => (
      <Button label="View" size="sm" variant={m.id === selected?.id ? 'primary' : 'secondary'} onClick={() => setSelectedId(m.id)} />
    )},
  ];

  return (
    <Page title="Send messages" description={`Signed in as ${me}. Messages are signed in this browser before they leave it.`}>
      <VStack gap={6}>
        {options.length === 0 && receivers.data && (
          <Banner status="info" title="No receivers yet" description="Register a Receiver (Bob) account in another tab first." />
        )}
        <Grid columns={{minWidth: 380, max: 2}} gap={6}>
          <Card padding={5}>
            <VStack gap={4}>
              <Heading level={2}>Compose</Heading>
              <Selector label="Receiver" value={receiver ?? undefined} options={options} placeholder="Choose a receiver"
                onChange={v => setReceiver(v)} />
              <TextArea label="Message" value={message} onChange={setMessage} rows={3} maxLength={1000}
                placeholder="Transfer Rs.500 to Bob" />
              <MetadataList>
                <MetadataListItem label="Message ID"><Code>{msgId}</Code></MetadataListItem>
                <MetadataListItem label="Signed text">
                  <Text type="code" wordBreak="break-all">{payload || 'DATA|sender|receiver|message-id|text'}</Text>
                </MetadataListItem>
                <MetadataListItem label="SHA-256">
                  <Text type="code" wordBreak="break-all">{hash || 'type a message'}</Text>
                </MetadataListItem>
              </MetadataList>
              <Text type="supporting" color="secondary">
                The receiver and message ID are signed together with the text, so the message cannot be redirected
                to someone else or accepted twice.
              </Text>
              {error && <Banner status="error" title="Not sent" description={error} />}
              <HStack>
                <Button label="Sign and send" variant="primary" isLoading={isSending}
                  isDisabled={!receiver || !message.trim()} onClick={send} />
              </HStack>
            </VStack>
          </Card>

          <Card padding={5}>
            <VStack gap={4}>
              <Heading level={2}>Message journey</Heading>
              <NetworkView sender={me} receiver={selected?.receiver ?? 'bob'} mode={network.data?.mode ?? 'off'}
                packet={selected ? {id: selected.id, state: selected.state, status: selected.status, reason: selected.reason} : null} />
            </VStack>
          </Card>
        </Grid>

        {selected && (
          <VStack gap={3}>
            <Heading level={2}>Selected message</Heading>
            <MetadataList columns="multi">
              <MetadataListItem label="To">{selected.receiver}</MetadataListItem>
              <MetadataListItem label="Message ID"><Code>{short(selected.msg_id, 16)}</Code></MetadataListItem>
              <MetadataListItem label="Sent"><Timestamp value={ms(selected.sent_at)} format="date_time" /></MetadataListItem>
              <MetadataListItem label="Bob's answer"><StatusBadge status={selected.status} state={selected.state} /></MetadataListItem>
            </MetadataList>
            <Text>{selected.message}</Text>
            <Mono title="SHA-256 of the signed text" value={selected.hash} />
            <Mono title="RSA-PSS signature (base64)" value={selected.signature} />
          </VStack>
        )}

        <VStack gap={3}>
          <Heading level={2}>Sent messages</Heading>
          <Table<SentMessage> data={messages} columns={columns} idKey="id" hasHover />
        </VStack>
      </VStack>
    </Page>
  );
}

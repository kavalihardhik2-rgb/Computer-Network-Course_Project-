// Mallory's attack lab. Everything here runs against this app's own simulated
// network and its real verification code; nothing reaches any other system.
import {useMemo, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Code} from '@astryxdesign/core/Code';
import {Divider} from '@astryxdesign/core/Divider';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {api, ApiError, type Network, type NetworkMode, type Packet} from '../lib/api';
import {authPayload, fingerprint, loadKey, sign} from '../lib/crypto';
import {useSession} from '../lib/session';
import {usePoll} from '../lib/usePoll';
import {NetworkView} from '../components/NetworkView';
import {AttackBadge, Mono, Page, StatusBadge, ms, short} from '../components/common';

const MODE_TEXT: Record<NetworkMode, string> = {
  off: 'Mallory is not on the network. Packets go straight to Bob and nothing is captured.',
  passive: 'Mallory copies every packet as it passes (eavesdropping). Packets still reach Bob unchanged.',
  intercept: 'Mallory holds every packet. Each one waits here until she forwards it, with or without changes.',
};

type AttackResult = {kind: 'tamper' | 'replay' | 'forward'; packet: Packet; before: string};
type ImpersonationResult = {target: string; nonce: string; keyFingerprint: string; ok: boolean; reason: string};

function explain(r: AttackResult): string {
  const p = r.packet;
  if (r.kind === 'tamper') {
    return p.status === 'REJECTED'
      ? `Bob hashed the text he received and it no longer matched the hash inside ${p.sender}'s signature. `
        + `Mallory cannot make a new signature without ${p.sender}'s private key, so the change was detected.`
      : 'Bob accepted the changed text. That should not happen: check the server log.';
  }
  if (r.kind === 'replay') {
    return p.status === 'REJECTED'
      ? p.reason?.startsWith('replay')
        ? 'The copy carries a genuine signature, but its message ID was already accepted once, so Bob refused it. '
          + 'Without this check the same instruction would have been carried out twice.'
        : `Bob rejected the copy: ${p.reason}.`
      : 'Bob accepted the copy. This happens only if the original was never accepted (for example it was tampered with first).';
  }
  return p.status === 'ACCEPTED'
    ? 'Mallory passed the packet on unchanged, so the signature still matched and Bob accepted it. She did read it, though.'
    : `Bob rejected it: ${p.reason}.`;
}

export function MalloryDashboard() {
  const {user} = useSession();
  const me = user!.username;
  const network = usePoll<Network>('/api/network');
  const traffic = usePoll<{packets: Packet[]}>('/api/attacks/traffic');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [newText, setNewText] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AttackResult | null>(null);
  const [target, setTarget] = useState('alice');
  const [impersonation, setImpersonation] = useState<ImpersonationResult | null>(null);

  const packets = traffic.data?.packets ?? [];
  const selected = useMemo(() => packets.find(p => p.id === selectedId) ?? packets[0] ?? null, [packets, selectedId]);
  const mode = network.data?.mode ?? 'off';

  const setMode = async (m: string) => {
    setError(null);
    try {
      await api('PUT', '/api/network', {mode: m});
      network.reload();
      traffic.reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const act = async (kind: AttackResult['kind'], p: Packet) => {
    setBusy(kind);
    setError(null);
    try {
      const res = await api<{packet: Packet}>('POST', `/api/attacks/${p.id}/${kind}`,
        kind === 'tamper' ? {message: newText} : undefined);
      setResult({kind, packet: res.packet, before: p.message});
      setSelectedId(res.packet.id);
      setNewText('');
      traffic.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const impersonate = async () => {
    setBusy('impersonate');
    setError(null);
    try {
      const mine = await loadKey(me);
      if (!mine) throw new Error("Mallory's private key is not in this browser.");
      const name = target.trim().toLowerCase();
      const ch = await api<{nonce: string}>('POST', '/api/auth/challenge', {purpose: 'login', username: name});
      // Mallory signs the victim's challenge with HER OWN key: she has no other.
      const signature = await sign(mine.privateKey, authPayload(name, ch.nonce));
      const fp = await fingerprint(mine.publicPem);
      try {
        await api('POST', '/api/auth/login', {username: name, nonce: ch.nonce, signature});
        // The returned token is deliberately not stored: this tab stays Mallory's.
        setImpersonation({target: name, nonce: ch.nonce, keyFingerprint: fp, ok: true, reason: 'login accepted'});
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        setImpersonation({target: name, nonce: ch.nonce, keyFingerprint: fp, ok: false, reason: e.message});
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const columns: TableColumn<Packet>[] = [
    {key: 'sent_at', header: 'Captured', width: pixel(110), renderCell: p => <Timestamp value={ms(p.sent_at)} format="relative_short" />},
    {key: 'sender', header: 'Route', width: pixel(140), renderCell: p => `${p.sender} → ${p.receiver}`},
    {key: 'message', header: 'Plaintext Mallory sees', width: proportional(2)},
    {key: 'attack', header: 'Attack', width: pixel(110), renderCell: p => <AttackBadge attack={p.attack} />},
    {key: 'status', header: 'Bob', width: pixel(110), renderCell: p => <StatusBadge status={p.status} state={p.state} />},
    {key: 'id', header: '', width: pixel(110), renderCell: p => (
      <Button label="Select" size="sm" variant={p.id === selected?.id ? 'primary' : 'secondary'}
        onClick={() => {
          setSelectedId(p.id);
          setNewText('');
        }} />
    )},
  ];

  return (
    <Page title="Attack lab" description="Mallory's view of the simulated network between Alice and Bob.">
      <VStack gap={6}>
        <Card padding={5}>
          <VStack gap={3}>
            <HStack gap={4} hAlign="between" vAlign="center" wrap="wrap">
              <Heading level={2}>Position on the network</Heading>
              <SegmentedControl label="Network mode" value={mode} onChange={setMode}>
                <SegmentedControlItem value="off" label="Off" />
                <SegmentedControlItem value="passive" label="Passive (eavesdrop)" />
                <SegmentedControlItem value="intercept" label="Intercept" />
              </SegmentedControl>
            </HStack>
            <Text color="secondary">{MODE_TEXT[mode]}</Text>
            {network.data?.set_by && <Text type="supporting" color="secondary">Last changed by {network.data.set_by}.</Text>}
          </VStack>
        </Card>

        {error && <Banner status="error" title="Action failed" description={error} isDismissable onDismiss={() => setError(null)} />}

        <Grid columns={{minWidth: 380, max: 2}} gap={6}>
          <Card padding={5}>
            {!selected ? (
              <EmptyState title="Nothing captured yet"
                description="Switch to Passive or Intercept, then send a message as Alice in another tab." />
            ) : (
              <VStack gap={4}>
                <Heading level={2}>Captured packet #{selected.id}</Heading>
                <Banner status="warning" title="Eavesdropping works"
                  description="Mallory reads the text below in plain form. A signature proves who wrote a message and that it is unchanged, but it does not hide it. Keeping it secret needs encryption, such as TLS or AES." />
                <MetadataList>
                  <MetadataListItem label="Route">{selected.sender} → {selected.receiver}</MetadataListItem>
                  <MetadataListItem label="Text">{selected.message}</MetadataListItem>
                  {selected.original_message && <MetadataListItem label="Original text">{selected.original_message}</MetadataListItem>}
                  <MetadataListItem label="Message ID"><Code>{short(selected.msg_id, 16)}</Code></MetadataListItem>
                  <MetadataListItem label="Bob's result"><StatusBadge status={selected.status} state={selected.state} /></MetadataListItem>
                  {selected.reason && <MetadataListItem label="Reason">{selected.reason}</MetadataListItem>}
                </MetadataList>
                <Mono title="Signature (copied as captured)" value={selected.signature} maxHeight={80} />
                <Divider />
                {selected.state === 'held' ? (
                  <VStack gap={3}>
                    <Text weight="semibold">This packet is waiting for Mallory.</Text>
                    <TextInput label="Change the text to" value={newText} onChange={setNewText}
                      placeholder="Transfer Rs.90000 to Mallory" description="The original signature is kept: Mallory cannot make a new one." />
                    <HStack gap={2} wrap="wrap">
                      <Button label="Tamper and forward" variant="destructive" isLoading={busy === 'tamper'}
                        isDisabled={!newText.trim() || newText === selected.message} onClick={() => act('tamper', selected)} />
                      <Button label="Forward unchanged" variant="secondary" isLoading={busy === 'forward'}
                        onClick={() => act('forward', selected)} />
                    </HStack>
                  </VStack>
                ) : (
                  <VStack gap={2}>
                    <Text color="secondary">Already delivered. Mallory still has a copy of the signed packet.</Text>
                    <HStack>
                      <Button label="Replay to Bob" variant="destructive" isLoading={busy === 'replay'}
                        onClick={() => act('replay', selected)} />
                    </HStack>
                  </VStack>
                )}
              </VStack>
            )}
          </Card>

          <Card padding={5}>
            <VStack gap={4}>
              <Heading level={2}>Packet journey</Heading>
              <NetworkView sender={selected?.sender ?? 'alice'} receiver={selected?.receiver ?? 'bob'} mode={mode}
                packet={selected ? {id: selected.id, state: selected.state, status: selected.status, reason: selected.reason,
                  attack: selected.attack, captured: Boolean(selected.captured)} : null} />
            </VStack>
          </Card>
        </Grid>

        {result && (
          <Banner status={result.packet.status === 'REJECTED' ? 'success' : 'warning'} collapsible={false}
            title={`${result.kind === 'tamper' ? 'Tampering' : result.kind === 'replay' ? 'Replay' : 'Forward'}: Bob ${result.packet.status === 'ACCEPTED' ? 'accepted' : 'rejected'} the packet`}
            description={explain(result)}>
            <MetadataList>
              <MetadataListItem label="Attack">{result.kind}</MetadataListItem>
              <MetadataListItem label="Original message">{result.packet.original_message ?? result.before}</MetadataListItem>
              {result.kind !== 'forward' && <MetadataListItem label="Message Bob received">{result.packet.message}</MetadataListItem>}
              <MetadataListItem label="Verification">signature with {result.packet.sender}'s public key, then message ID</MetadataListItem>
              <MetadataListItem label="Bob's reason">{result.packet.reason}</MetadataListItem>
            </MetadataList>
          </Banner>
        )}

        <Card padding={5}>
          <VStack gap={3}>
            <Heading level={2}>Impersonation</Heading>
            <Text color="secondary">
              Mallory asks the server for a login challenge as another user and signs it with her own private key,
              the only one she has. The server checks it against the victim's registered public key.
            </Text>
            <HStack gap={3} vAlign="end" wrap="wrap">
              <TextInput label="Pretend to be" value={target} onChange={setTarget} width={220} />
              <Button label="Try to log in" variant="destructive" isLoading={busy === 'impersonate'}
                isDisabled={!target.trim()} onClick={impersonate} />
            </HStack>
            {impersonation && (
              <Banner status={impersonation.ok ? 'error' : 'success'} collapsible={false}
                title={impersonation.ok ? `Logged in as ${impersonation.target}` : `Login as ${impersonation.target} refused`}
                description={impersonation.ok
                  ? 'The server accepted the signature. That should not happen: check which key is registered.'
                  : `Server: "${impersonation.reason}". Only ${impersonation.target}'s private key can make a signature that their public key accepts.`}>
                <MetadataList>
                  <MetadataListItem label="Challenge"><Code>{impersonation.nonce}</Code></MetadataListItem>
                  <MetadataListItem label="Signed with">Mallory's key {short(impersonation.keyFingerprint, 23)}</MetadataListItem>
                </MetadataList>
              </Banner>
            )}
          </VStack>
        </Card>

        <VStack gap={3}>
          <Heading level={2}>Captured traffic</Heading>
          <Table<Packet> data={packets} columns={columns} idKey="id" hasHover
            emptyState={<EmptyState title="No traffic captured" isCompact />} />
        </VStack>
      </VStack>
    </Page>
  );
}

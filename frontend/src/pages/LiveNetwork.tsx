// The whole network as an observer sees it: every packet, what Mallory did, and Bob's result.
import {useMemo, useState} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Grid} from '@astryxdesign/core/Grid';
import {VStack} from '@astryxdesign/core/Layout';
import {List, ListItem} from '@astryxdesign/core/List';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import type {HistoryRow, Network} from '../lib/api';
import {usePoll} from '../lib/usePoll';
import {NetworkView} from '../components/NetworkView';
import {AttackBadge, Page, StatusBadge, ms} from '../components/common';

export function LiveNetwork() {
  const network = usePoll<Network>('/api/network');
  const history = usePoll<{history: HistoryRow[]}>('/api/history');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const rows = (history.data?.history ?? []).slice(0, 12);
  const selected = useMemo(() => rows.find(r => r.id === selectedId) ?? rows[0] ?? null, [rows, selectedId]);
  const mode = network.data?.mode ?? 'off';

  return (
    <Page title="Live network" description={`Mallory is ${mode === 'off' ? 'off the network' : mode === 'passive' ? 'eavesdropping' : 'intercepting packets'}. The newest packet is shown first; updates every 2 seconds.`}>
      <Grid columns={{minWidth: 360, max: 2}} gap={6}>
        <Card padding={5}>
          <VStack gap={4}>
            <Heading level={2}>{selected ? `Packet #${selected.id}: ${selected.sender} → ${selected.receiver}` : 'Waiting for traffic'}</Heading>
            <NetworkView sender={selected?.sender ?? 'alice'} receiver={selected?.receiver ?? 'bob'} mode={mode}
              packet={selected ? {id: selected.id, state: selected.state, status: selected.status, reason: selected.reason,
                attack: selected.attack, captured: selected.captured} : null} />
          </VStack>
        </Card>
        <VStack gap={3}>
          <Heading level={2}>Recent packets</Heading>
          {rows.length === 0 ? (
            <EmptyState title="No packets yet" description="Send a message as a sender to see it travel." />
          ) : (
            <List hasDividers>
              {rows.map(r => (
                <ListItem key={r.id} isSelected={r.id === selected?.id}
                  label={`#${r.id} ${r.sender} → ${r.receiver}`}
                  description={<Text type="supporting" color="secondary">
                    <Timestamp value={ms(r.sent_at)} format="relative_short" hasTooltip={false} /> · {r.reason ?? 'in transit'}
                  </Text>}
                  endContent={<VStack gap={1} hAlign="end"><StatusBadge status={r.status} state={r.state} /><AttackBadge attack={r.attack} /></VStack>}
                  onClick={() => setSelectedId(r.id)} />
              ))}
            </List>
          )}
          <Button label="Open full history" variant="secondary" href="/app/history" />
        </VStack>
      </Grid>
    </Page>
  );
}

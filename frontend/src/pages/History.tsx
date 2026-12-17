// Communication history. Shows hashes and results only: no message text, no keys.
import {Code} from '@astryxdesign/core/Code';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {VStack} from '@astryxdesign/core/Layout';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import type {HistoryRow} from '../lib/api';
import {usePoll} from '../lib/usePoll';
import {AttackBadge, Page, StatusBadge, ms, short} from '../components/common';

export function History() {
  const history = usePoll<{history: HistoryRow[]}>('/api/history', 3000);
  const rows = history.data?.history ?? [];

  const columns: TableColumn<HistoryRow>[] = [
    {key: 'id', header: '#', width: pixel(56)},
    {key: 'sent_at', header: 'Time', width: pixel(150), renderCell: r => <Timestamp value={ms(r.sent_at)} format="date_time" />},
    {key: 'sender', header: 'Sender', width: pixel(90)},
    {key: 'receiver', header: 'Receiver', width: pixel(90)},
    {key: 'msg_id', header: 'Message ID', width: pixel(120), renderCell: r => <Code>{short(r.msg_id, 10)}</Code>},
    {key: 'hash', header: 'SHA-256', width: pixel(120), renderCell: r => <Code>{short(r.hash, 10)}</Code>},
    {key: 'status', header: 'Verification', width: pixel(120), renderCell: r => <StatusBadge status={r.status} state={r.state} />},
    {key: 'attack', header: 'Attack', width: pixel(130), renderCell: r => (
      <VStack gap={1}>
        <AttackBadge attack={r.attack} />
        {r.captured && <Text type="supporting" color="secondary">read by Mallory</Text>}
        {r.replay_of && <Text type="supporting" color="secondary">copy of #{r.replay_of}</Text>}
      </VStack>
    )},
    {key: 'reason', header: 'Reason', width: proportional(1, {minWidth: 200}), renderCell: r => <Text color="secondary">{r.reason ?? 'held in transit'}</Text>},
  ];

  return (
    <Page title="Communication history" description={`${rows.length} packets. Message text and keys are not shown here; the hash identifies each message.`}>
      <Table<HistoryRow> data={rows} columns={columns} idKey="id" density="compact" hasHover
        emptyState={<EmptyState title="No messages yet" isCompact />} />
    </Page>
  );
}

// Security overview. Started from the Astryx `dashboard` template.
// Every number comes from /api/stats and /api/events, which count real packets and events.
import {Card} from '@astryxdesign/core/Card';
import {Grid} from '@astryxdesign/core/Grid';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Badge} from '@astryxdesign/core/Badge';
import {StatusDot} from '@astryxdesign/core/StatusDot';
import {Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis} from 'recharts';
import type {SecurityEvent, Stats} from '../lib/api';
import {usePoll} from '../lib/usePoll';
import {Page, ms} from '../components/common';

// Same colours as the StatusDot variants used in the legend.
const COLORS = {accepted: 'var(--color-success)', rejected: 'var(--color-error)', attacks: 'var(--color-warning)'};

export const EVENT_LABELS: Record<string, {label: string; variant: 'success' | 'error' | 'warning' | 'info' | 'neutral'}> = {
  message_sent: {label: 'Message sent', variant: 'neutral'},
  message_accepted: {label: 'Accepted', variant: 'success'},
  message_rejected: {label: 'Rejected', variant: 'error'},
  eavesdrop: {label: 'Eavesdropped', variant: 'warning'},
  tamper: {label: 'Tampering', variant: 'warning'},
  replay: {label: 'Replay', variant: 'warning'},
  impersonation: {label: 'Impersonation', variant: 'error'},
  login: {label: 'Login', variant: 'info'},
  login_failed: {label: 'Login failed', variant: 'error'},
  key_registered: {label: 'Key registered', variant: 'info'},
  key_replaced: {label: 'Key replaced', variant: 'info'},
  key_revoked: {label: 'Key revoked', variant: 'warning'},
  network_mode: {label: 'Network mode', variant: 'neutral'},
};

function Metric({label, value, note}: {label: string; value: number | string; note: string}) {
  return (
    <Card>
      <VStack gap={1}>
        <Heading level={4} accessibilityLevel={3}>{label}</Heading>
        <Heading level={2} accessibilityLevel={4}>{value}</Heading>
        <Text type="supporting" color="secondary">{note}</Text>
      </VStack>
    </Card>
  );
}

function Legend({variant, label}: {variant: 'success' | 'error' | 'warning'; label: string}) {
  return (
    <HStack gap={1} vAlign="center">
      <StatusDot variant={variant} label={label} />
      <Text type="supporting" color="secondary">{label}</Text>
    </HStack>
  );
}

export function eventSummary(e: SecurityEvent): string {
  const who = e.actor ?? 'unknown';
  switch (e.type) {
    case 'message_sent': return `${who} sent a message to ${e.target}`;
    case 'message_accepted': return `${who} accepted a message from ${e.target}`;
    case 'message_rejected': return `${who} rejected a message from ${e.target}: ${e.detail}`;
    case 'eavesdrop': return `${who} captured ${e.target}'s packet #${e.packet_id}`;
    case 'tamper': return `${who} changed ${e.target}'s packet #${e.packet_id}`;
    case 'replay': return `${who} replayed ${e.target}'s packet as #${e.packet_id}`;
    case 'impersonation': return `${who} tried to log in as ${e.target}: ${e.detail}`;
    case 'login_failed': return `Failed login as ${e.target}: ${e.detail}`;
    case 'network_mode': return `${who} set the network to ${e.detail}`;
    case 'key_registered': return `${who} registered a key (${e.detail})`;
    default: return `${who}`;
  }
}

export function Monitor() {
  const stats = usePoll<Stats>('/api/stats', 3000);
  const events = usePoll<{events: SecurityEvent[]}>('/api/events?limit=25', 3000);
  const c = stats.data?.counts;
  const timeline = (stats.data?.timeline ?? []).map(t => ({
    ...t, label: new Date(t.minute * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}),
  }));

  const columns: TableColumn<SecurityEvent>[] = [
    {key: 'created_at', header: 'When', width: pixel(110), renderCell: e => <Timestamp value={ms(e.created_at)} format="relative_short" />},
    {key: 'type', header: 'Event', width: pixel(150), renderCell: e => {
      const l = EVENT_LABELS[e.type] ?? {label: e.type, variant: 'neutral' as const};
      return <Badge variant={l.variant} label={l.label} />;
    }},
    {key: 'detail', header: 'What happened', width: proportional(1), renderCell: e => eventSummary(e)},
  ];

  return (
    <Page title="Security overview" description="Live counts from this server's packets and security events. Updates every 3 seconds.">
      <VStack gap={6}>
        <Grid columns={{minWidth: 200, max: 4}} gap={4}>
          <Metric label="Messages transmitted" value={c?.transmitted ?? '–'} note={`${c?.held ?? 0} held by Mallory now`} />
          <Metric label="Verified and accepted" value={c?.accepted ?? '–'} note="Valid signature, new message ID" />
          <Metric label="Rejected" value={c?.rejected ?? '–'} note="Invalid signature or replay" />
          <Metric label="Eavesdropped packets" value={c?.eavesdrop ?? '–'} note="Plaintext read by Mallory" />
          <Metric label="Tampering detected" value={c ? `${c.tamper_detected} / ${c.tamper}` : '–'} note="Changed messages rejected / attempted" />
          <Metric label="Replays detected" value={c ? `${c.replay_detected} / ${c.replay}` : '–'} note="Copies rejected / attempted" />
          <Metric label="Impersonation attempts" value={c?.impersonation ?? '–'} note="Logins signed with the wrong key, all refused" />
          <Metric label="Registered users" value={c?.users ?? '–'} note="Each with a public key on file" />
        </Grid>

        <Card>
          <VStack gap={3}>
            <Heading level={2}>Activity, last 30 minutes</Heading>
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={timeline} margin={{top: 5, right: 10, left: 0, bottom: 5}}>
                <CartesianGrid horizontal vertical={false} stroke="var(--color-border)" />
                <XAxis dataKey="label" interval={4} tick={{fontSize: 12, fill: 'var(--color-text-secondary)'}} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} width={32} tick={{fontSize: 12, fill: 'var(--color-text-secondary)'}} axisLine={false} tickLine={false} />
                <Tooltip cursor={{fill: 'var(--color-background-muted)'}}
                  contentStyle={{background: 'var(--color-background-popover)', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-container, 8px)'}} />
                <Bar isAnimationActive={false} dataKey="accepted" name="Accepted" stackId="a" fill={COLORS.accepted} />
                <Bar isAnimationActive={false} dataKey="rejected" name="Rejected" stackId="a" fill={COLORS.rejected} />
                <Bar isAnimationActive={false} dataKey="attacks" name="Attack events" stackId="a" fill={COLORS.attacks} />
              </BarChart>
            </ResponsiveContainer>
            <HStack gap={6} wrap="wrap">
              <Legend variant="success" label="Accepted" />
              <Legend variant="error" label="Rejected" />
              <Legend variant="warning" label="Attack events (eavesdrop, tamper, replay, impersonation)" />
            </HStack>
          </VStack>
        </Card>

        <VStack gap={3}>
          <Heading level={2}>Recent security events</Heading>
          <Table<SecurityEvent> data={events.data?.events ?? []} columns={columns} idKey="id" density="compact" />
        </VStack>
      </VStack>
    </Page>
  );
}

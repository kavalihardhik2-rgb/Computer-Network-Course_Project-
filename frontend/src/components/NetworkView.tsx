// Alice -> network -> Bob, with Mallory on the wire, for one packet.
// The picture and the steps are driven by the packet's real state from the server.
import {VStack} from '@astryxdesign/core/Layout';
import {Stepper, Step} from '@astryxdesign/core/Stepper';
import {Text} from '@astryxdesign/core/Text';
import type {NetworkMode, Status} from '../lib/api';

export type PacketView = {
  id: number;
  state: 'held' | 'delivered';
  status: Status;
  reason: string | null;
  /** Unknown (undefined) for Alice and Bob: they cannot see what happened on the wire. */
  attack?: 'none' | 'tamper' | 'replay';
  captured?: boolean;
};

type Props = {
  sender: string;
  receiver: string;
  mode: NetworkMode;
  packet: PacketView | null;
  /** Hide the step list (for small panels). */
  isCompact?: boolean;
};

const reducedMotion = () =>
  typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

function packetColor(p: PacketView | null) {
  if (!p) return 'var(--color-text-secondary)';
  if (p.state === 'held') return 'var(--color-warning)';
  return p.status === 'ACCEPTED' ? 'var(--color-success)' : 'var(--color-error)';
}

function NetworkDiagram({sender, receiver, mode, packet}: Props) {
  const malloryOn = mode !== 'off' || packet?.captured === true;
  const color = packetColor(packet);
  const animate = packet && !reducedMotion();
  // Path of the packet: Alice -> middle of the wire -> Bob (stops in the middle while held).
  const path = packet?.state === 'held' ? 'M 110 120 L 300 120' : 'M 110 120 L 490 120';
  const end = packet?.state === 'held' ? 300 : 490;
  const label = {fontFamily: 'var(--font-family-body)', fontSize: 14, fill: 'var(--color-text-primary)'};
  const sub = {fontFamily: 'var(--font-family-body)', fontSize: 12, fill: 'var(--color-text-secondary)'};

  return (
    <svg viewBox="0 0 600 200" width="100%" role="img"
      aria-label={`${sender} to ${receiver}. Network mode ${mode}.${packet ? ` Packet ${packet.state}${packet.status ? `, ${packet.status}` : ''}.` : ''}`}>
      {/* the wire */}
      <line x1="110" y1="120" x2="490" y2="120" stroke="var(--color-border-emphasized)" strokeWidth="2" />
      {/* Mallory's tap on the wire */}
      <line x1="300" y1="120" x2="300" y2="62" stroke={malloryOn ? 'var(--color-error)' : 'var(--color-border)'}
        strokeWidth="2" strokeDasharray="4 4" />
      <circle cx="300" cy="40" r="22" fill={malloryOn ? 'var(--color-error-muted)' : 'var(--color-background-muted)'}
        stroke={malloryOn ? 'var(--color-error)' : 'var(--color-border)'} strokeWidth="2" />
      <text x="300" y="45" textAnchor="middle" {...label} fontWeight={600}>M</text>
      <text x="340" y="36" {...label}>Mallory</text>
      <text x="340" y="54" {...sub}>{mode === 'off' ? 'not listening' : mode === 'passive' ? 'reading traffic' : 'holding packets'}</text>

      {/* Alice and Bob */}
      {[{x: 70, name: sender, role: 'Alice · signs'}, {x: 530, name: receiver, role: 'Bob · verifies'}].map(n => (
        <g key={n.x}>
          <circle cx={n.x} cy="120" r="34" fill="var(--color-background-card)" stroke="var(--color-accent)" strokeWidth="2" />
          <text x={n.x} y="125" textAnchor="middle" {...label} fontWeight={600}>{n.name.slice(0, 8)}</text>
          <text x={n.x} y="178" textAnchor="middle" {...sub}>{n.role}</text>
        </g>
      ))}

      {/* the packet */}
      {packet && (
        <g key={`${packet.id}-${packet.state}-${packet.status}`}>
          <rect x="-14" y="-10" width="28" height="20" rx="4" fill={color} transform={animate ? undefined : `translate(${end} 120)`}>
            {animate && <animateMotion dur="1.2s" fill="freeze" path={path} />}
          </rect>
          {packet.state === 'delivered' && (
            <text x="530" y="74" textAnchor="middle" {...label} fill={color} fontWeight={700}>
              {packet.status === 'ACCEPTED' ? '✓ accepted' : '✕ rejected'}
            </text>
          )}
          {packet.state === 'held' && (
            <text x="300" y="150" textAnchor="middle" {...label} fill={'var(--color-text-warning)'} fontWeight={600}>
              {packet.captured === undefined ? 'in transit' : 'held by Mallory'}
            </text>
          )}
        </g>
      )}
    </svg>
  );
}

function networkStep(p: PacketView): {label: string; description: string; status: 'success' | 'warning' | 'error' | 'accent'} {
  if (p.captured === undefined) {
    return p.state === 'held'
      ? {label: 'In transit', description: 'No answer from Bob yet', status: 'accent'}
      : {label: 'Crossed the network', description: 'Alice and Bob cannot see what happened on the wire', status: 'accent'};
  }
  if (p.attack === 'tamper') return {label: 'Changed in transit', description: 'Mallory edited the text but could not re-sign it', status: 'error'};
  if (p.attack === 'replay') return {label: 'Replayed', description: 'Mallory sent a captured copy again', status: 'error'};
  if (p.state === 'held') return {label: 'Held by Mallory', description: 'Waiting: forward, tamper or let go', status: 'warning'};
  if (p.captured) return {label: 'Read by Mallory', description: 'The plaintext was visible on the wire', status: 'warning'};
  return {label: 'Passed untouched', description: 'Nobody was listening', status: 'success'};
}

export function NetworkView(props: Props) {
  const p = props.packet;
  const net = p ? networkStep(p) : null;
  const active = !p ? 0 : p.state === 'held' ? 3 : 5;
  return (
    <VStack gap={4}>
      <NetworkDiagram {...props} />
      {!props.isCompact && p && net && (
        <Stepper activeStep={active} orientation="vertical" density="compact" label="Packet journey">
          <Step step={0} label="Hash" description="SHA-256 of the signed text, in Alice's browser" status="success" />
          <Step step={1} label="Sign" description="RSA-PSS with Alice's private key, which never leaves her browser" status="success" />
          <Step step={2} label="Transmit" description="Text, message ID and signature sent as plaintext" status="success" />
          <Step step={3} label={net.label} description={net.description} status={net.status} />
          <Step step={4} label="Verify" description="Bob checks the signature with Alice's registered public key, then the message ID"
            status={p.state === 'delivered' ? 'success' : 'accent'} />
          <Step step={5} label={p.state === 'delivered' ? (p.status === 'ACCEPTED' ? 'Accepted' : 'Rejected') : 'Result'}
            description={p.reason ?? 'Not delivered yet'}
            status={p.state !== 'delivered' ? 'accent' : p.status === 'ACCEPTED' ? 'success' : 'error'} />
        </Stepper>
      )}
      {!p && !props.isCompact && <Text type="supporting" color="secondary">Send or select a message to see its journey.</Text>}
    </VStack>
  );
}

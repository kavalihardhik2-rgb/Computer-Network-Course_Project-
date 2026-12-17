import type {ReactNode} from 'react';
import {Badge} from '@astryxdesign/core/Badge';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {Layout, LayoutContent, LayoutHeader, VStack, HStack} from '@astryxdesign/core/Layout';
import {Heading, Text} from '@astryxdesign/core/Text';
import type {Status} from '../lib/api';

export function Page({title, description, actions, children}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Layout
      height="fill"
      contentWidth={1200}
      header={
        <LayoutHeader hasDivider>
          <HStack gap={4} hAlign="between" vAlign="center" wrap="wrap">
            <VStack gap={1}>
              <Heading level={1}>{title}</Heading>
              {description && <Text type="body" color="secondary">{description}</Text>}
            </VStack>
            {actions}
          </HStack>
        </LayoutHeader>
      }
      content={
        <LayoutContent padding={6}>
          {children}
        </LayoutContent>
      }
    />
  );
}

export function StatusBadge({status, state}: {status: Status; state?: 'held' | 'delivered'}) {
  if (state === 'held') return <Badge variant="warning" label="Held" />;
  if (status === 'ACCEPTED') return <Badge variant="success" label="Accepted" />;
  if (status === 'REJECTED') return <Badge variant="error" label="Rejected" />;
  return <Badge variant="neutral" label="Pending" />;
}

export function AttackBadge({attack}: {attack: 'none' | 'tamper' | 'replay'}) {
  if (attack === 'tamper') return <Badge variant="orange" label="Tampered" />;
  if (attack === 'replay') return <Badge variant="purple" label="Replay" />;
  return null;
}

/** Long values (hashes, signatures, keys) in a copyable block. */
export function Mono({title, value, maxHeight = 120}: {title: string; value: string; maxHeight?: number}) {
  return <CodeBlock code={value} title={title} hasLanguageLabel={false} isWrapped size="sm" width="100%" maxHeight={maxHeight} />;
}

export const short = (s: string, n = 12) => (s.length > n ? `${s.slice(0, n)}…` : s);
export const ms = (seconds: number | null | undefined) => (seconds ? Math.round(seconds * 1000) : 0);

// Landing page. Started from the Astryx `centered-hero` template.
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Divider} from '@astryxdesign/core/Divider';
import {Grid} from '@astryxdesign/core/Grid';
import {Icon} from '@astryxdesign/core/Icon';
import {VStack, HStack, Layout, LayoutContent, LayoutHeader} from '@astryxdesign/core/Layout';
import {List, ListItem} from '@astryxdesign/core/List';
import {Section} from '@astryxdesign/core/Section';
import {Table} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {
  ArrowRightIcon,
  BugAntIcon,
  FingerPrintIcon,
  InboxIcon,
  LockClosedIcon,
  MoonIcon,
  PaperAirplaneIcon,
  ShieldCheckIcon,
  SunIcon,
} from '@heroicons/react/24/outline';
import {NetworkView} from '../components/NetworkView';
import type {ColorMode} from '../main';
import {useSession, ROLE_INFO} from '../lib/session';

const PEOPLE = [
  {icon: PaperAirplaneIcon, name: 'Alice, the sender',
    text: 'Writes a message, hashes it with SHA-256 and signs it in her browser with her private key.'},
  {icon: InboxIcon, name: 'Bob, the receiver',
    text: "Looks up Alice's registered public key and checks the signature and the message ID before accepting."},
  {icon: BugAntIcon, name: 'Mallory, the attacker',
    text: 'Sits on the network. She can read packets, change them, send them again, or claim to be Alice.'},
];

const STEPS = [
  {icon: FingerPrintIcon, title: '1. Hash',
    text: 'The message is reduced to a 256-bit SHA-256 fingerprint. Change one letter and the fingerprint changes completely.'},
  {icon: LockClosedIcon, title: '2. Sign',
    text: "The fingerprint is signed with the sender's private key (RSA-PSS, 2048-bit). Only that key can make this signature."},
  {icon: ShieldCheckIcon, title: '3. Verify',
    text: "Anyone with the sender's public key can check it. A wrong key or a changed message makes the check fail."},
];

type Row = {id: string; attack: string; result: string; property: string};
const SCENARIOS: Row[] = [
  {id: '1', attack: 'Normal: nobody interferes', result: 'Accepted', property: 'Authentication, integrity'},
  {id: '2', attack: 'Eavesdropping: Mallory reads the packet', result: 'Accepted, but Mallory sees the text', property: 'Signatures do not give confidentiality'},
  {id: '3', attack: 'Tampering: Mallory edits the text', result: 'Rejected: invalid signature', property: 'Integrity'},
  {id: '4', attack: 'Replay: Mallory sends a copy again', result: 'Rejected: message ID already used', property: 'Freshness'},
  {id: '5', attack: "Impersonation: Mallory signs Alice's login with her own key", result: 'Login refused', property: 'Authentication'},
];

export function Landing({mode, onToggleMode}: {mode: ColorMode; onToggleMode: () => void}) {
  const {user} = useSession();
  const start = user ? ROLE_INFO[user.role].home : '/register';

  return (
    <Layout
      height="auto"
      contentWidth={1120}
      header={
        <LayoutHeader hasDivider>
          <HStack gap={3} hAlign="between" vAlign="center">
            <HStack gap={2} vAlign="center">
              <Icon icon={ShieldCheckIcon} color="accent" />
              <Text type="body" weight="bold">Digital Signature Authentication</Text>
            </HStack>
            <HStack gap={2} vAlign="center">
              <Button label={mode === 'light' ? 'Dark mode' : 'Light mode'} variant="ghost" isIconOnly
                icon={<Icon icon={mode === 'light' ? MoonIcon : SunIcon} size="sm" />} onClick={onToggleMode} />
              {user
                ? <Button label="Open dashboard" variant="secondary" href={start} />
                : <Button label="Sign in" variant="secondary" href="/login" />}
            </HStack>
          </HStack>
        </LayoutHeader>
      }
      content={
        <LayoutContent role="main" padding={6}>
          <VStack gap={10}>
            {/* Hero */}
            <VStack gap={6} hAlign="center">
              <VStack gap={3} hAlign="center">
                <Heading level={1} type="display-2" justify="center" textWrap="balance">
                  See how digital signatures stop network attacks
                </Heading>
                <Text type="large" color="secondary" justify="center" textWrap="balance">
                  Alice signs, Bob verifies, Mallory attacks. Every signature here is real RSA-PSS cryptography,
                  made in your browser, and every result comes from the server's actual checks.
                </Text>
              </VStack>
              <HStack gap={3} wrap="wrap" hAlign="center">
                <Button label={user ? 'Open your dashboard' : 'Create an account'} variant="primary" href={start}
                  endContent={<Icon icon={ArrowRightIcon} size="sm" color="inherit" />} />
                <Button label="How it works" variant="secondary" href="#how" />
              </HStack>
            </VStack>

            <Section variant="muted" padding={6}>
              <VStack hAlign="center">
                <VStack maxWidth={720} width="100%">
                  <NetworkView sender="Alice" receiver="Bob" mode="passive" packet={null} isCompact />
                </VStack>
              </VStack>
            </Section>

            {/* How it works */}
            <VStack gap={4}>
              <Heading level={2} id="how">How a digital signature works</Heading>
              <Grid columns={{minWidth: 260, max: 3}} gap={4}>
                {STEPS.map(s => (
                  <VStack key={s.title} gap={2}>
                    <Icon icon={s.icon} color="accent" size="lg" />
                    <Heading level={3}>{s.title}</Heading>
                    <Text color="secondary">{s.text}</Text>
                  </VStack>
                ))}
              </Grid>
              <Text color="secondary">
                Logging in works the same way: the server sends a random one-time challenge and you sign it.
                There are no passwords, and your private key never leaves this browser.
              </Text>
            </VStack>

            <Divider />

            {/* The three roles */}
            <VStack gap={4}>
              <Heading level={2}>Alice, Bob and Mallory</Heading>
              <Grid columns={{minWidth: 260, max: 3}} gap={4}>
                {PEOPLE.map(p => (
                  <Card key={p.name} padding={5}>
                    <VStack gap={2}>
                      <Icon icon={p.icon} color="accent" />
                      <Heading level={3}>{p.name}</Heading>
                      <Text color="secondary">{p.text}</Text>
                    </VStack>
                  </Card>
                ))}
              </Grid>
            </VStack>

            {/* Scenarios */}
            <VStack gap={4}>
              <Heading level={2}>The five scenarios</Heading>
              <Table<Row> data={SCENARIOS} idKey="id" columns={[
                {key: 'attack', header: 'What happens'},
                {key: 'result', header: "Bob's result"},
                {key: 'property', header: 'What it shows'},
              ]} />
            </VStack>

            {/* Try it */}
            <VStack gap={4}>
              <Heading level={2}>Try it in three tabs</Heading>
              <List listStyle="decimal" hasDividers>
                <ListItem label={<Text>Open three tabs of this site. Each tab keeps its own login.</Text>} />
                <ListItem label={<Text>Register one account per role: a Sender (Alice), a Receiver (Bob) and an Attacker (Mallory).</Text>} />
                <ListItem label={<Text>As Mallory, switch the network to Passive or Intercept.</Text>} />
                <ListItem label={<Text>As Alice, send Bob a message. Then, as Mallory, read, tamper with or replay it.</Text>} />
                <ListItem label={<Text>As Bob, see which messages were accepted and why the others were rejected.</Text>} />
              </List>
              <HStack>
                <Button label={user ? 'Open your dashboard' : 'Get started'} variant="primary" href={start} />
              </HStack>
            </VStack>
          </VStack>
        </LayoutContent>
      }
    />
  );
}

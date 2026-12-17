import {useEffect, type ReactNode} from 'react';
import {AppShell} from '@astryxdesign/core/AppShell';
import {Center} from '@astryxdesign/core/Center';
import {Divider} from '@astryxdesign/core/Divider';
import {Icon} from '@astryxdesign/core/Icon';
import {NavIcon} from '@astryxdesign/core/NavIcon';
import {SideNav, SideNavHeading, SideNavItem, SideNavSection} from '@astryxdesign/core/SideNav';
import {Spinner} from '@astryxdesign/core/Spinner';
import {
  ArrowRightStartOnRectangleIcon,
  BugAntIcon,
  ChartBarIcon,
  ClockIcon,
  InboxIcon,
  KeyIcon,
  MoonIcon,
  PaperAirplaneIcon,
  ShieldCheckIcon,
  SignalIcon,
  SunIcon,
} from '@heroicons/react/24/outline';
import type {ColorMode} from './main';
import {navigate, usePath} from './lib/router';
import {ROLE_INFO, useSession} from './lib/session';
import {Landing} from './pages/Landing';
import {Auth} from './pages/Auth';
import {AliceDashboard} from './pages/Alice';
import {BobDashboard} from './pages/Bob';
import {MalloryDashboard} from './pages/Mallory';
import {Monitor} from './pages/Monitor';
import {LiveNetwork} from './pages/LiveNetwork';
import {History} from './pages/History';
import {Keys} from './pages/Keys';
import type {Role} from './lib/api';

type Props = {mode: ColorMode; onToggleMode: () => void};

// Route -> page, and which roles may open it (empty = any logged-in user).
const ROUTES: Record<string, {roles: Role[]; page: () => ReactNode}> = {
  '/app/send': {roles: ['sender'], page: () => <AliceDashboard />},
  '/app/inbox': {roles: ['receiver'], page: () => <BobDashboard />},
  '/app/attack': {roles: ['attacker'], page: () => <MalloryDashboard />},
  '/app/monitor': {roles: [], page: () => <Monitor />},
  '/app/network': {roles: [], page: () => <LiveNetwork />},
  '/app/history': {roles: [], page: () => <History />},
  '/app/keys': {roles: [], page: () => <Keys />},
};

function Redirect({to}: {to: string}) {
  useEffect(() => navigate(to, true), [to]);
  return null;
}

export function App({mode, onToggleMode}: Props) {
  const path = usePath();
  const {user, isLoading, logout} = useSession();

  if (path === '/') return <Landing mode={mode} onToggleMode={onToggleMode} />;
  if (isLoading) {
    return (
      <Center axis="both" minHeight="100dvh">
        <Spinner size="lg" label="Loading" />
      </Center>
    );
  }
  if (path === '/login' || path === '/register') {
    return user ? <Redirect to={ROLE_INFO[user.role].home} /> : <Auth initialTab={path === '/register' ? 'register' : 'login'} />;
  }
  if (!user) return <Redirect to="/login" />;

  const route = ROUTES[path];
  // Unknown path or a dashboard for another role: go to this user's own dashboard.
  if (!route || (route.roles.length > 0 && !route.roles.includes(user.role))) {
    return <Redirect to={ROLE_INFO[user.role].home} />;
  }

  const info = ROLE_INFO[user.role];
  const home = {
    sender: {label: 'Send messages', icon: PaperAirplaneIcon},
    receiver: {label: 'Inbox', icon: InboxIcon},
    attacker: {label: 'Attack lab', icon: BugAntIcon},
  }[user.role];

  return (
    <AppShell
      sideNav={
        <SideNav
          collapsible
          header={
            <SideNavHeading
              heading="Digital Signatures"
              subheading={`${info.persona} · ${user.username}`}
              icon={<NavIcon icon={<Icon icon={ShieldCheckIcon} size="sm" />} />}
              headingHref="/"
            />
          }
          footer={
            <SideNavSection title="Account" isHeaderHidden>
              <SideNavItem label="My keys" icon={KeyIcon} href="/app/keys" isSelected={path === '/app/keys'} />
              <SideNavItem label={mode === 'light' ? 'Dark mode' : 'Light mode'} icon={mode === 'light' ? MoonIcon : SunIcon}
                onClick={onToggleMode} />
              <SideNavItem label="Sign out" icon={ArrowRightStartOnRectangleIcon}
                onClick={() => logout().then(() => navigate('/login'))} />
            </SideNavSection>
          }>
          <SideNavSection title={`${info.persona} (${info.title})`}>
            <SideNavItem label={home.label} icon={home.icon} href={info.home} isSelected={path === info.home} />
          </SideNavSection>
          <Divider />
          <SideNavSection title="Monitoring">
            <SideNavItem label="Security overview" icon={ChartBarIcon} href="/app/monitor" isSelected={path === '/app/monitor'} />
            <SideNavItem label="Live network" icon={SignalIcon} href="/app/network" isSelected={path === '/app/network'} />
            <SideNavItem label="History" icon={ClockIcon} href="/app/history" isSelected={path === '/app/history'} />
          </SideNavSection>
        </SideNav>
      }>
      {route.page()}
    </AppShell>
  );
}

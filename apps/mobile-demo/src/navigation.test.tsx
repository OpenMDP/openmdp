/** The stack: each route opens its own screen (H13). */
import { expect, it, jest } from '@jest/globals';
import type { ReactElement, ReactNode } from 'react';

import { Navigation, type RootStackParamList } from './navigation';
import { ChatScreen } from './screens/ChatScreen';
import { HoldersScreen } from './screens/HoldersScreen';
import { IntroductionScreen } from './screens/IntroductionScreen';
import { PairScreen } from './screens/PairScreen';
import { PeersScreen } from './screens/PeersScreen';
import { QrTestScreen } from './screens/QrTestScreen';
import { ServingScreen } from './screens/ServingScreen';
import { StatusScreen } from './screens/StatusScreen';

jest.mock('./mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../modules/mdp-platform', () => ({}));
jest.mock('@react-navigation/native', () => ({ NavigationContainer: 'NavigationContainer' }));
jest.mock('@react-navigation/native-stack', () => ({
  createNativeStackNavigator: () => ({ Navigator: 'Navigator', Screen: 'Screen' }),
}));

it('each route opens its own screen, and the app starts on Peers', () => {
  const navigator = (Navigation() as ReactElement<{ children: ReactElement<{ initialRouteName: string; children: ReactNode[] }> }>).props.children;
  const screens = navigator.props.children as ReactElement<{ name: string; component: unknown }>[];
  const expected: Record<keyof RootStackParamList, unknown> = {
    Peers: PeersScreen,
    Chat: ChatScreen,
    Pair: PairScreen,
    Holders: HoldersScreen,
    Serving: ServingScreen,
    Introduction: IntroductionScreen,
    Status: StatusScreen,
    QrTest: QrTestScreen,
  };
  expect(navigator.props.initialRouteName).toBe('Peers');
  expect(Object.fromEntries(screens.map((s) => [s.props.name, s.props.component]))).toEqual(expected);
});

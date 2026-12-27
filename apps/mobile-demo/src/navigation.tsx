/**
 * The app's screens and how to reach them: one native stack.
 *
 * `RootStackParamList` is the list of screens and the parameters each takes;
 * TypeScript checks every `navigation.navigate(...)` against it.
 */
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator, type NativeStackScreenProps } from '@react-navigation/native-stack';

import type { IntroHandle } from './mdp/types';
import { ChatScreen } from './screens/ChatScreen';
import { HoldersScreen } from './screens/HoldersScreen';
import { IntroductionScreen } from './screens/IntroductionScreen';
import { PairScreen } from './screens/PairScreen';
import { PeersScreen } from './screens/PeersScreen';
import { QrTestScreen } from './screens/QrTestScreen';
import { ServingScreen } from './screens/ServingScreen';
import { StatusScreen } from './screens/StatusScreen';
import type { PairRef } from './state/store';

export type RootStackParamList = {
  Peers: undefined;
  /** The pair, by number and which pair holding it (`PairRef`): a Chat for a pair removed since says so. */
  Chat: PairRef;
  Pair: undefined;
  Holders: undefined;
  /** This device as a holder for its peers. */
  Serving: undefined;
  /** An introduction's handle is never used for two entries in one run of the node (the core's `EntryHandle`). */
  Introduction: { handle: IntroHandle };
  Status: undefined;
  /** Debug builds only: the QR raw-bytes round trip. */
  QrTest: undefined;
};

/** Props of a screen in the stack, e.g. `ScreenProps<'Chat'>`. */
export type ScreenProps<Name extends keyof RootStackParamList> = NativeStackScreenProps<RootStackParamList, Name>;

const Stack = createNativeStackNavigator<RootStackParamList>();

export function Navigation() {
  return (
    <NavigationContainer>
      <Stack.Navigator initialRouteName="Peers" screenOptions={{ headerBackButtonDisplayMode: 'minimal' }}>
        <Stack.Screen name="Peers" component={PeersScreen} options={{ title: 'MDP demo' }} />
        <Stack.Screen name="Chat" component={ChatScreen} />
        <Stack.Screen name="Pair" component={PairScreen} />
        <Stack.Screen name="Holders" component={HoldersScreen} />
        <Stack.Screen name="Serving" component={ServingScreen} options={{ title: 'Hold for peers' }} />
        <Stack.Screen name="Introduction" component={IntroductionScreen} />
        <Stack.Screen name="Status" component={StatusScreen} />
        {__DEV__ && <Stack.Screen name="QrTest" component={QrTestScreen} options={{ title: 'QR test' }} />}
      </Stack.Navigator>
    </NavigationContainer>
  );
}

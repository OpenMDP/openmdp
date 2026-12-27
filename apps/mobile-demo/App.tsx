/**
 * The app's root. The node starts here, once, before any screen renders;
 * from then on screens read the state store and send commands to the node.
 */
import { StatusBar } from 'expo-status-bar';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { startNode } from './src/mdp/runtime';
import { Navigation } from './src/navigation';

startNode();

export default function App() {
  return (
    <SafeAreaProvider>
      <StatusBar style="dark" />
      <Navigation />
    </SafeAreaProvider>
  );
}

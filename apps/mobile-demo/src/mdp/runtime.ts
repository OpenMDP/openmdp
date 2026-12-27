/**
 * Starts the node once for the life of the app and connects it to the rest:
 *
 * - its files come from `mdp-platform`: the store in `noBackupFilesDir/mdp`,
 *   opened within its root (gap S1), the kept port in the settings directory;
 * - saved names and holder choices are loaded, and the holder choices are
 *   applied again as soon as the node reports the pairs it loaded (`Ready`,
 *   gap R1);
 * - the setting "Hold messages for my peers" is given at the start, on or
 *   off: the node does not store it, and a start with holding off erases
 *   what an earlier run held;
 * - node events go to the state store and to the log (logcat `ReactNativeJS`,
 *   one `mdp: event ...` line each, as `mdp-demo` prints them); the node's
 *   status, and what it does as a holder while it serves, are read into the
 *   store every few seconds while the app is in the foreground (React Native pauses JS timers in the background; events
 *   still arrive);
 * - on Android a foreground service keeps the process, and so the node,
 *   running in the background; it is stopped if the node stops for good
 *   (found by a status read: every few seconds, and at once on an `Error` or
 *   `EventsDropped` event, which also arrive in the background), and not started if the
 *   node stopped first;
 * - network changes from the platform go to the node.
 *
 * Only a node that does not start, or stops for good (`NotRunning`), shows
 * as not running. Anything else that fails on the way (settings, a status
 * read, network monitoring, the service) shows as a warning and the rest
 * goes on.
 */
import { PermissionsAndroid, Platform } from 'react-native';

import type { EventSubscription } from 'expo';

import {
  addNetworkChangeListener,
  getNetworkType,
  getPaths,
  startEndpointService,
  stopEndpointService,
} from '../../modules/mdp-platform';
import { policyOf, servingConfirmed } from '../state/serving';
import { keepSettingsSaved, loadSettings } from '../state/settings';
import {
  applyNodeEvent,
  getState,
  servingOf,
  setHolderChoice,
  setHoldersApplied,
  setNetworkType,
  setNodeError,
  setServiceStatus,
  setStatus,
  setWarning,
} from '../state/store';
import { type MdpNode, startMdpNode } from './node';
import type { NodeEvent } from './types';

const STATUS_EVERY_MS = 3_000;
/** A line in the log (logcat `ReactNativeJS`) every this many status reads: the node is alive. */
const HEARTBEAT_EVERY = 20;

let node: MdpNode | undefined;
let started = false;
/** Reads the node's status now (`startNode`); a node that stopped for good is found so. */
let readStatusNow: (() => void) | undefined;

export function startNode() {
  if (started) return;
  started = true;

  loadSettings();
  keepSettingsSaved();

  let running: MdpNode;
  let paths: ReturnType<typeof getPaths>;
  try {
    paths = getPaths();
    running = startMdpNode(
      { storeDir: paths.storeDir, storeRoot: paths.storeRoot, portFile: `${paths.settingsDir}/port` },
      onEvent,
      policyOf(servingOf(getState())),
    );
  } catch (e) {
    console.error(`mdp: the node did not start: ${message(e)}`);
    setNodeError(message(e));
    return;
  }
  node = running;
  console.log(`mdp: node started, store ${paths.storeDir}`);

  void keepRunningInBackground(running);

  let network: EventSubscription | undefined;
  let reads = 0;
  const readStatus = () => {
    if (node !== running) return; // Stopped already: everything was stopped once.
    try {
      const status = running.status();
      setStatus(status);
      readServices(running);
      if (reads++ % HEARTBEAT_EVERY === 0) {
        console.log(`mdp: alive, bound ${status.bound ?? 'none'}, ${status.peers.length} pairs`);
      }
    } catch (e) {
      const why = message(e);
      if (!why.startsWith('NotRunning')) {
        setWarning('status', `Status unavailable: ${why}`); // Busy, for one: the node still runs.
        return;
      }
      // The node stopped for good (the driver failed): stop everything that says it runs.
      console.error(`mdp: the node stopped: ${why}`);
      node = undefined;
      clearInterval(polling);
      network?.remove();
      try {
        stopEndpointService();
      } catch (stop) {
        console.warn(`mdp: the foreground service did not stop: ${message(stop)}`);
      }
      setNodeError(why);
    }
  };

  // Without these the driver's own route check (every 2 s) still finds a changed network.
  try {
    setNetworkType(getNetworkType());
  } catch (e) {
    setWarning('network', `Network monitoring unavailable: ${message(e)}`);
  }
  try {
    network = addNetworkChangeListener((change) => {
      setNetworkType(change.networkType);
      running.networkChanged();
    });
  } catch (e) {
    setWarning('network', `Network monitoring unavailable: ${message(e)}`);
  }

  const polling = setInterval(readStatus, STATUS_EVERY_MS);
  readStatusNow = readStatus;
  readStatus();
}

/**
 * What the node does as a holder, read after its status. Skipped while the
 * setting is off, the node has said so and nothing failed: then there is
 * nothing to show, and the read would only make the JS thread wait. A read
 * that fails is a warning; `NotRunning` is the caller's.
 */
function readServices(running: MdpNode) {
  const { services } = getState();
  const serving = servingOf(getState());
  if (!serving.on && servingConfirmed(serving, services) && !services?.holdingFailed) return;
  try {
    setServiceStatus(running.serviceStatus());
  } catch (e) {
    if (message(e).startsWith('NotRunning')) throw e;
    setWarning('serving', `Holding status unavailable: ${message(e)}`);
  }
}

/**
 * Android: ask to show notifications (13+), then start the foreground
 * service. The service runs without the notification permission; a service
 * that does not start is a warning, not a stop. The person may answer the
 * request after the node stopped for good: then nothing starts.
 */
async function keepRunningInBackground(running: MdpNode) {
  try {
    if (Platform.OS === 'android' && Platform.Version >= 33) {
      await PermissionsAndroid.request(PermissionsAndroid.PERMISSIONS.POST_NOTIFICATIONS);
    }
  } catch (e) {
    console.warn(`mdp: notification permission not asked: ${message(e)}`);
  }
  if (node !== running || getState().nodeError) return;
  try {
    startEndpointService();
  } catch (e) {
    setWarning('service', `Background running unavailable: ${message(e)}`);
  }
}

/**
 * The saved holder choices, applied again (gap R1) once the store has kept
 * only those whose pair and holder the node loaded (`Ready`). `false`: the
 * node has no such pair: the choice is forgotten. A call that fails (`Busy`)
 * proves nothing: the choice stays saved, and Holder setup shows it as not
 * confirmed until the node reports that holder for the pair.
 */
function applyHolderChoices(running: MdpNode) {
  for (const [pair, holder] of Object.entries(getState().holderChoice)) {
    if (holder === undefined) continue;
    try {
      if (running.setHolders(Number(pair), [holder])) {
        setHoldersApplied(Number(pair), [holder]);
      } else {
        console.warn(`mdp: holder choice for ${pair} dropped: no such pair`);
        setHolderChoice(Number(pair), undefined);
      }
    } catch (e) {
      // One choice not applied must not stop the rest.
      console.warn(`mdp: holder choice for ${pair} not confirmed: ${message(e)}`);
    }
  }
}

function onEvent(event: NodeEvent) {
  console.log(`mdp: event ${JSON.stringify(event)}`);
  applyNodeEvent(event);
  if (event.type === 'Ready' && node) applyHolderChoices(node);
  // An Error may be the node's last word (`driver stopped unexpectedly`, then
  // `NotRunning`), and that Error may itself be among events lost, which
  // `EventsDropped` reports. Events arrive in the background too, when status
  // reads are paused: a read now says whether it still runs, and stops
  // everything that says it does if not. Otherwise it leaves it running, and
  // the read shows it.
  // (`status()` answers inside the listener: `ref/mdp-ffi`, tests/failure.rs.)
  // Holding may have failed too: what the node said of it before no longer counts.
  if (event.type === 'Error' || event.type === 'EventsDropped') {
    setServiceStatus(undefined);
    readStatusNow?.();
  }
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** The running node. Screens call commands through this. None from the moment a call said it has stopped for good. */
export function getNode(): MdpNode {
  if (!node || getState().nodeError) throw new Error(`the node is not running: ${getState().nodeError ?? 'not started'}`);
  return node;
}

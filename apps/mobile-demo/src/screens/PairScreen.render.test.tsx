/**
 * The Pair screen mounted (test-renderer, React Native's Jest host
 * components): one ceremony owned per visit, also under Strict Mode (R2);
 * nothing can complete an ended ceremony (R3); a rejected payload can be
 * tried again; the typed text goes to the node untouched (D6); the field
 * offers no copy or paste menu (R1); a camera that cannot start is said (R19).
 * Once paired, the same offer stays for the other device to read (K8), also
 * when the screen's effect runs again (L7); a node that stops for good ends
 * an open ceremony (K9), and input made before the stop does nothing after
 * it (P2); no ceremony starts while no new pair may be made (K6, L1); one
 * camera question at a time (P1), and a Scan press made before a scanner
 * was on and stopped asks nothing (Q1); a completion with no answer is not
 * said to have failed (P4); Cancel ends the ceremony before the screen goes
 * (Q3), and its code with it (S1), but a Cancel made for another ceremony
 * does nothing (S2); leaving by the header or Android Back ends it before
 * the screen goes, too (S3); a camera that gives a scanner on a retry clears
 * its earlier refusal (Q6); a ceremony replaced by another screen's ends on
 * its own screen at once (T3), saying only that another pairing was
 * requested, which may not start (U1); a press of any button delivered
 * after the person left does nothing, not even ask for the camera (Y5), and
 * a Save name delivered after the pair it names was removed restores no
 * label (X3), while one pressed on screen names the peer (Y6). Every root a
 * test mounts is unmounted after it (L10).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { Root, TestInstance } from 'test-renderer';

import type { QrScannerProps } from '../../modules/mdp-platform';
import type { ScreenProps } from '../navigation';

type Store = typeof import('../state/store');
/** Each test loads a store and a ceremony owner of its own, with the React, renderer, helpers and screen that use them: the tests hold in any order. */
let act: typeof import('react').act;
let Activity: typeof import('react').Activity;
let createRoot: typeof import('test-renderer').createRoot;
let buttonsOf: typeof import('../testing/buttons').buttonsOf;
let isDisabled: typeof import('../testing/buttons').isDisabled;
let tapButton: typeof import('../testing/buttons').tapButton;
let applyNodeEvent: Store['applyNodeEvent'];
let getState: Store['getState'];
let removePeer: Store['removePeer'];
let setNodeError: Store['setNodeError'];
let setPeerName: Store['setPeerName'];
let setSettings: Store['setSettings'];
let settingsWithout: Store['settingsWithout'];
let OUTCOME_UNKNOWN: typeof import('../state/ceremony').OUTCOME_UNKNOWN;
let REPLACED: typeof import('../state/ceremony').REPLACED;
let CAMERA_UNAVAILABLE: typeof import('./PairScreen').CAMERA_UNAVAILABLE;
let CANCELLED: typeof import('./PairScreen').CANCELLED;
let PairScreen: typeof import('./PairScreen').PairScreen;

jest.mock('../mdp/runtime', () => ({ getNode: jest.fn() }));
jest.mock('../../modules/mdp-platform', () => {
  const scanner: { props?: QrScannerProps } = {};
  return {
    scanner,
    QrScanner: (props: QrScannerProps) => {
      scanner.props = props;
      return null;
    },
    readSettings: jest.fn(),
    writeSettings: jest.fn(),
  };
});
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let scanner: { props?: QrScannerProps };
let node: Record<string, jest.Mock<any>>;
let goBack: jest.Mock;
/** The screen's `beforeRemove` listener, as React Navigation calls it when the route is about to go (header back, Android Back, goBack). */
let removing: (() => void) | undefined;
let addListener: jest.Mock<any>;
let root: Root;
/** Every root mounted in the current test, unmounted after it. */
let roots: Root[] = [];

beforeEach(() => {
  jest.resetModules();
  ({ act, Activity } = jest.requireActual<typeof import('react')>('react'));
  ({ createRoot } = jest.requireActual<typeof import('test-renderer')>('test-renderer'));
  ({ buttonsOf, isDisabled, tapButton } = jest.requireActual<typeof import('../testing/buttons')>('../testing/buttons'));
  ({ applyNodeEvent, getState, removePeer, setNodeError, setPeerName, setSettings, settingsWithout } = jest.requireActual<Store>('../state/store'));
  ({ OUTCOME_UNKNOWN, REPLACED } = jest.requireActual<typeof import('../state/ceremony')>('../state/ceremony'));
  ({ CAMERA_UNAVAILABLE, CANCELLED, PairScreen } = jest.requireActual<typeof import('./PairScreen')>('./PairScreen'));
  // The node's list of its pairs at start: new pairs may be made from here (settings permitting).
  applyNodeEvent({ type: 'Ready', pairs: [], refused: [] });
  let n = 0;
  node = {
    pairingStart: jest.fn(() => {
      n += 1;
      return { payload: new Uint8Array([n]), text: `offer-${n}` };
    }),
    pairingCancel: jest.fn(),
    pairingCompleteText: jest.fn(() => ({ peer: 4 })),
    pairingCompleteBytes: jest.fn(() => ({ peer: 5 })),
  };
  jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockReturnValue(node);
  scanner = jest.requireMock<{ scanner: typeof scanner }>('../../modules/mdp-platform').scanner;
  scanner.props = undefined;
  goBack = jest.fn();
  removing = undefined;
  addListener = jest.fn((event: string, listener: () => void) => {
    if (event === 'beforeRemove') removing = listener;
    return () => {
      if (removing === listener) removing = undefined;
    };
  });
});

afterEach(async () => {
  for (const r of roots) await act(async () => r.unmount());
  roots = [];
  jest.restoreAllMocks();
});

/** Whether the visit mounted last is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let visit: { focused: boolean };

/** A new visit's props: shown until the test leaves it (`leaveByBack`). */
const props = () => {
  const shown = { focused: true };
  visit = shown;
  return { navigation: { goBack, addListener, isFocused: () => shown.focused }, route: { key: 'Pair', name: 'Pair' } } as unknown as ScreenProps<'Pair'>;
};

async function mount(strict = false) {
  root = createRoot({ isStrictMode: strict });
  roots.push(root);
  await act(async () => root.render(<PairScreen {...props()} />));
}

/** Unmounts the current root now (a test that checks what leaving does). */
async function leave() {
  const r = root;
  roots = roots.filter((x) => x !== r);
  await act(async () => r.unmount());
}

/** Back, as React Navigation does it: the route is removed (no longer shown, `beforeRemove`), then the screen goes. */
async function leaveByBack() {
  visit.focused = false;
  await act(async () => removing!());
  await leave();
}

const byLabel = (label: string): TestInstance[] =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

function text(node: TestInstance | string): string {
  return typeof node === 'string' ? node : node.children.map(text).join('');
}

const textOf = (label: string) => byLabel(label).map(text);

/** Taps the element with this label, as the device would (refused while disabled). */
const press = (label: string) => tapButton(byLabel(label)[0], label);

/** The `onPress` the button with this label has now, to call later, as a tap delivered late would be. */
function pressableOf(label: string): () => unknown {
  let fiber = byLabel(label)[0].unstable_fiber;
  while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
  return fiber!.memoizedProps.onPress;
}

async function type(label: string, value: string) {
  const [field] = byLabel(label);
  await act(async () => field.props.onChangeText(value));
}

const TYPED = "Other device's payload text";

/** The bytes each own QR code on screen is drawn from (its `QrCode` component's `bytes`). */
const qrBytes = () =>
  byLabel('Own pairing QR code').map((found) => {
    let fiber = found.unstable_fiber;
    while (fiber && fiber.memoizedProps?.bytes === undefined) fiber = fiber.return;
    return fiber?.memoizedProps.bytes as Uint8Array;
  });

/** Everything that could complete a pairing, or start reading a code. */
const COMPLETING = ['Pair with typed text', "Scan the other device's code", TYPED, 'QR scanner', 'Stop scanning'];

describe('one ceremony per visit (R2)', () => {
  it('shows the offer it started, and cancels it on leaving', async () => {
    await mount();
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a scan that arrives after leaving completes nothing (M6)', async () => {
    await mount();
    await press("Scan the other device's code");
    const { onScan } = scanner.props!;
    await leave();
    await act(async () => onScan(new Uint8Array([9])));
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
  });

  it('a Pair press with typed text, delivered after leaving, completes nothing', async () => {
    await mount();
    await type(TYPED, 'ab');
    const savedPair = pressableOf('Pair with typed text');
    await leave();
    await act(async () => savedPair());
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
  });

  it('a second scan once paired completes nothing again (M6)', async () => {
    await mount();
    await press("Scan the other device's code");
    const { onScan } = scanner.props!;
    await act(async () => onScan(new Uint8Array([7])));
    await act(async () => onScan(new Uint8Array([8])));
    expect(node.pairingCompleteBytes).toHaveBeenCalledTimes(1);
  });

  it('a scan that arrives after Stop scanning completes nothing (N3)', async () => {
    await mount();
    await press("Scan the other device's code");
    const { onScan } = scanner.props!;
    await press('Stop scanning');
    await act(async () => onScan(new Uint8Array([9])));
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    expect(text(root.container)).not.toContain('Paired.');
  });

  it("after Stop and Scan again, the first scanner's scan, camera error and Stop do nothing; the second scanner stays on and completes (N3)", async () => {
    await mount();
    await press("Scan the other device's code");
    const { onScan: firstScan, onCameraError: firstError } = scanner.props!;
    const firstStop = pressableOf('Stop scanning');
    await press('Stop scanning');
    await press("Scan the other device's code");
    expect(byLabel('Stop scanning')).toHaveLength(1);
    await act(async () => firstScan(new Uint8Array([9])));
    await act(async () => firstError!());
    await act(async () => firstStop());
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    expect(byLabel('Pairing refused')).toHaveLength(0);
    expect(byLabel('Stop scanning')).toHaveLength(1);
    await act(async () => scanner.props!.onScan(new Uint8Array([7])));
    expect(node.pairingCompleteBytes.mock.calls).toEqual([[new Uint8Array([7])]]);
    expect(text(root.container)).toContain('Paired.');
  });

  it('under Strict Mode (effects run twice) the offer shown is the one still open', async () => {
    await mount(true);
    const starts = node.pairingStart.mock.calls.length;
    expect(starts).toBeGreaterThan(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(starts - 1);
    expect(textOf('Own pairing text')).toEqual([`offer-${starts}`]);
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(starts);
  });

  it('a node that stopped for good meanwhile: leaving cancels on the node that holds the ceremony, and does not throw (C1)', async () => {
    await mount();
    jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockImplementation(() => {
      throw new Error('the node is not running: NotRunning');
    });
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a ceremony that cannot start is said, and nothing is cancelled', async () => {
    node.pairingStart.mockImplementation(() => {
      throw new Error('Busy');
    });
    await mount();
    expect(textOf('Pairing refused')).toEqual(['Cannot pair now: Busy']);
    expect(byLabel(TYPED)).toHaveLength(0);
    await leave();
    expect(node.pairingCancel).not.toHaveBeenCalled();
  });
});

describe('completing', () => {
  it('passes the typed text exactly as typed (D6)', async () => {
    await mount();
    await type(TYPED, ' ab c\n');
    await press('Pair with typed text');
    expect(node.pairingCompleteText).toHaveBeenCalledWith(' ab c\n');
  });

  it('a rejected payload leaves the ceremony open: the reason shows and Pair can be tried again', async () => {
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('PayloadRejected: bad text');
    });
    await mount();
    await type(TYPED, 'a b');
    await press('Pair with typed text');
    expect(textOf('Pairing refused')[0]).toMatch(/^Not paired: PayloadRejected: bad text \(it has a space/);
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(node.pairingCompleteText).toHaveBeenCalledTimes(2);
  });

  it('after any other failure nothing can complete the ceremony: only the reason and Cancel stay (R3)', async () => {
    node.pairingCompleteText.mockImplementation(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(textOf('Pairing ended')).toHaveLength(1);
    expect(textOf('Pairing refused')).toEqual(['Not paired: Pairing: cannot store']);
    for (const gone of ['Pair with typed text', "Scan the other device's code", TYPED, 'Own pairing text', 'Own pairing QR code']) {
      expect(byLabel(gone)).toHaveLength(0);
    }
    await press('Cancel pairing');
    expect(goBack).toHaveBeenCalledTimes(1);
  });

  it('a completion that got no answer (Busy) ends the pairing here without saying it failed; a late Paired changes nothing on screen; nothing is retried (P4)', async () => {
    node.pairingCompleteText.mockImplementation(() => {
      throw new Error('Busy');
    });
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    const outcome = () => {
      expect(textOf('Pairing ended')).toHaveLength(1);
      expect(textOf('Pairing refused')).toEqual([OUTCOME_UNKNOWN]);
      expect(text(root.container)).not.toContain('Not paired');
      for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
      expect(byLabel('Cancel pairing')).toHaveLength(1);
    };
    outcome();
    // The node finishes the completion after all and announces a pair: which ceremony it came from is not inferred here.
    await act(async () => applyNodeEvent({ type: 'Paired', peer: 4 }));
    outcome();
    expect(text(root.container)).not.toContain('Paired.');
    expect(node.pairingCompleteText).toHaveBeenCalledTimes(1);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
  });

  it('a scanned code goes to the node as bytes', async () => {
    await mount();
    await press("Scan the other device's code");
    await act(async () => scanner.props!.onScan(new Uint8Array([7, 8])));
    expect(Array.from(node.pairingCompleteBytes.mock.calls[0][0] as Uint8Array)).toEqual([7, 8]);
  });
});

describe('once paired here, the other device may still need this offer (K8)', () => {
  it('the same offer bytes and text stay with the naming step; nothing completes again; Save name names the new peer and goes back (Y6)', async () => {
    await mount();
    const [before] = qrBytes();
    expect(Array.from(before as Uint8Array)).toEqual([1]);
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(text(root.container)).toContain('Paired. Let the other device read this offer before leaving.');
    expect(qrBytes()).toEqual([before]);
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    for (const gone of COMPLETING) expect(byLabel(gone)).toHaveLength(0);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(node.pairingCompleteText).toHaveBeenCalledTimes(1);
    // 4 has no label yet (Y6): Save name is what gives it one.
    await act(async () => setSettings(settingsWithout(getState(), 4)));
    expect(getState().names[4]).toBeUndefined();
    await type('Name for the paired peer', 'Laptop');
    await press('Save peer name');
    expect(getState().names[4]).toBe('Laptop');
    expect(goBack).toHaveBeenCalledTimes(1);
  });

  it('the same after a scanned code; Save name names the peer the node paired (5), not another (Z5)', async () => {
    await mount();
    await press("Scan the other device's code");
    await act(async () => scanner.props!.onScan(new Uint8Array([7])));
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    expect(qrBytes()).toHaveLength(1);
    for (const gone of COMPLETING) expect(byLabel(gone)).toHaveLength(0);
    // The node paired 5 (pairingCompleteBytes); 4 is another peer, with a name of its own.
    await act(async () => {
      setSettings(settingsWithout(getState(), 5));
      setPeerName(4, 'Kept');
    });
    expect(getState().names[5]).toBeUndefined();
    await type('Name for the paired peer', 'Desk');
    await press('Save peer name');
    expect(getState().names[5]).toBe('Desk');
    expect(getState().names[4]).toBe('Kept');
  });
});

describe('the paired offer stays when the effect runs again (L7)', () => {
  /** The screen inside an `Activity`: hiding and showing it runs its effect's cleanup and then the effect again, keeping its state, as Fast Refresh does. */
  const view = (mode: 'visible' | 'hidden') => (
    <Activity mode={mode}>
      <PairScreen {...props()} />
    </Activity>
  );

  async function mountInActivity() {
    root = createRoot();
    roots.push(root);
    await act(async () => root.render(view('visible')));
  }

  async function replayEffect() {
    await act(async () => root.render(view('hidden')));
    await act(async () => root.render(view('visible')));
  }

  it('after pairing: the same offer and the naming step; no other ceremony starts', async () => {
    await mountInActivity();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    const [before] = qrBytes();
    await replayEffect();
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    expect(qrBytes()).toEqual([before]);
    expect(byLabel('Save peer name')).toHaveLength(1);
    for (const gone of COMPLETING) expect(byLabel(gone)).toHaveLength(0);
  });

  it('before pairing (R2, unchanged): the old ceremony is cancelled and the new one shown', async () => {
    await mountInActivity();
    await replayEffect();
    expect(node.pairingStart).toHaveBeenCalledTimes(2);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
  });

  it("before pairing, with text typed, a refusal shown and the scanner on: the new offer starts with none of them, and the old scanner's callback completes nothing (M6)", async () => {
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('PayloadRejected: bad text');
    });
    await mountInActivity();
    await type(TYPED, 'a b');
    await press('Pair with typed text');
    await type(TYPED, 'typed-for-offer-1');
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('PayloadRejected: bad text');
    });
    await press('Pair with typed text');
    expect(textOf('Pairing refused')).toHaveLength(1);
    await press("Scan the other device's code");
    expect(byLabel('Stop scanning')).toHaveLength(1);
    const { onScan: oldScan, onCameraError: oldCameraError } = scanner.props!;
    await replayEffect();
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    expect(byLabel(TYPED)[0].props.value).toBe('');
    expect(isDisabled(byLabel('Pair with typed text')[0])).toBe(true);
    expect(byLabel('Pairing refused')).toHaveLength(0);
    expect(byLabel('Stop scanning')).toHaveLength(0);
    await act(async () => oldScan(new Uint8Array([9])));
    await act(async () => oldCameraError!());
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    expect(byLabel('Pairing refused')).toHaveLength(0);
    expect(node.pairingCompleteText).toHaveBeenCalledTimes(2);
    expect(text(root.container)).not.toContain('Paired.');
    // The new offer completes from what is read for it.
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText).toHaveBeenLastCalledWith('typed-for-offer-2');
    expect(text(root.container)).toContain('Paired.');
  });

  it("a text change made for the old offer, delivered after the new one started, does not reach it: the field stays empty, Pair disabled, nothing completes; the field is a new one (N2)", async () => {
    await mountInActivity();
    const [oldField] = byLabel(TYPED);
    const oldChange = oldField.props.onChangeText as (text: string) => void;
    const oldFiber = oldField.unstable_fiber;
    await replayEffect();
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    await act(async () => oldChange('typed-for-offer-1'));
    const [field] = byLabel(TYPED);
    expect(field.props.value).toBe('');
    expect(isDisabled(byLabel('Pair with typed text')[0])).toBe(true);
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    expect([field.unstable_fiber, field.unstable_fiber?.alternate]).not.toContain(oldFiber);
    // The new offer's own field still takes its input.
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText.mock.calls).toEqual([['typed-for-offer-2']]);
  });

  it('a Pair press made for the old offer, with its typed text, delivered after the new one started, completes nothing; the new offer completes from its own text (P5)', async () => {
    await mountInActivity();
    await type(TYPED, 'typed-for-offer-1');
    const oldPair = pressableOf('Pair with typed text');
    await replayEffect();
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    await act(async () => oldPair());
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    expect(text(root.container)).not.toContain('Paired.');
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText.mock.calls).toEqual([['typed-for-offer-2']]);
  });

  it('a Scan press made for the old offer, delivered after the new one started, does not ask for the camera (P1)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    const request = jest.spyOn(rn.PermissionsAndroid, 'request').mockResolvedValue('granted' as never);
    await mountInActivity();
    const oldScan = pressableOf("Scan the other device's code");
    await replayEffect();
    await act(async () => oldScan());
    expect(request).not.toHaveBeenCalled();
    expect(byLabel('Stop scanning')).toHaveLength(0);
  });

  it('a camera permission answered after the offer was replaced turns no scanner on (M6)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    let answer!: (value: string) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    await mountInActivity();
    await press("Scan the other device's code");
    await replayEffect();
    await act(async () => answer('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(0);
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
  });

  it("the old offer's camera answer, arriving while the new offer asks for the camera, leaves the new question in place: its answer turns on a scanner that Stop turns off (P1)", async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    const answers: ((value: string) => void)[] = [];
    jest.spyOn(rn.PermissionsAndroid, 'request').mockImplementation(() => new Promise((resolve) => answers.push(resolve)) as never);
    await mountInActivity();
    await press("Scan the other device's code");
    await replayEffect();
    await press("Scan the other device's code");
    expect(answers).toHaveLength(2);
    await act(async () => answers[0]('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(0);
    await act(async () => answers[1]('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    await press('Stop scanning');
    expect(byLabel('Stop scanning')).toHaveLength(0);
  });

  it('a camera permission request that fails after the offer was replaced says nothing of the new one (M6)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    let fail!: (e: Error) => void;
    jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise((_, reject) => (fail = reject)) as never);
    await mountInActivity();
    await press("Scan the other device's code");
    await replayEffect();
    await act(async () => fail(new Error('no activity')));
    expect(byLabel('Pairing refused')).toHaveLength(0);
  });

  it('after the ceremony ended: no other ceremony starts, and only the reason and Cancel stay (M6)', async () => {
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('Pairing: cannot store');
    });
    await mountInActivity();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(textOf('Pairing ended')).toHaveLength(1);
    await replayEffect();
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(textOf('Pairing ended')).toHaveLength(1);
    expect(textOf('Pairing refused')).toEqual(['Not paired: Pairing: cannot store']);
    for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
  });
});

describe('no new pair may be made now (K6, L1)', () => {
  it('settings that differ from the file and cannot be written now: no ceremony, the reason, nothing to cancel; once written, a ceremony starts', async () => {
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    setPeerName(9, 'Not saved');
    await mount();
    expect(node.pairingStart).not.toHaveBeenCalled();
    expect(textOf('Pairing refused')[0]).toMatch(/^Cannot pair now: the settings could not be saved \(disk full\)/);
    expect(byLabel('Own pairing text')).toHaveLength(0);
    await leave();
    expect(node.pairingCancel).not.toHaveBeenCalled();
    writeSettings.mockReset();
    await mount();
    expect(writeSettings).toHaveBeenCalledTimes(1);
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
  });

  it('a node that is not running is said as that, before the settings are looked at (L11)', async () => {
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockReset();
    setPeerName(9, 'Changed again');
    jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode.mockImplementation(() => {
      throw new Error('the node is not running: Store: in use');
    });
    await mount();
    expect(textOf('Pairing refused')).toEqual(['Cannot pair now: the node is not running: Store: in use']);
    expect(writeSettings).not.toHaveBeenCalled();
  });
});

describe('one camera question at a time (P1)', () => {
  /** Android, with each camera request answered only when the test says. */
  function pendingCamera() {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    const answers: { resolve: (value: string) => void; reject: (e: Error) => void }[] = [];
    const request = jest
      .spyOn(rn.PermissionsAndroid, 'request')
      .mockImplementation(() => new Promise((resolve, reject) => answers.push({ resolve, reject })) as never);
    return { request, answers };
  }

  it('Scan pressed again before the camera answered (also by a saved handler) asks nothing; after the answer and Stop, nothing turns the camera back on', async () => {
    const { request, answers } = pendingCamera();
    await mount();
    const savedScan = pressableOf("Scan the other device's code");
    await press("Scan the other device's code");
    await press("Scan the other device's code");
    await act(async () => savedScan());
    expect(request).toHaveBeenCalledTimes(1);
    await act(async () => answers[0].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    await press('Stop scanning');
    for (const answer of answers) await act(async () => answer.resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(0);
    expect(request).toHaveBeenCalledTimes(1);
    expect(byLabel('Pairing refused')).toHaveLength(0);
  });

  it('a refused camera is said once, and Scan asks again afterwards', async () => {
    const { request, answers } = pendingCamera();
    await mount();
    await press("Scan the other device's code");
    await press("Scan the other device's code");
    await act(async () => answers[0].resolve('denied'));
    expect(textOf('Pairing refused')).toEqual(['Not paired: the camera permission was not given; type the text instead']);
    await press("Scan the other device's code");
    expect(request).toHaveBeenCalledTimes(2);
    await act(async () => answers[1].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    expect(byLabel('Pairing refused')).toHaveLength(0); // The refusal no longer holds (Q6).
  });

  it('a Scan press saved before the scanner was on and stopped asks nothing; a Scan pressed since asks and turns it on (Q1)', async () => {
    const { request, answers } = pendingCamera();
    await mount();
    const savedScan = pressableOf("Scan the other device's code");
    await act(async () => savedScan());
    await act(async () => answers[0].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    await press('Stop scanning');
    await act(async () => savedScan());
    expect(request).toHaveBeenCalledTimes(1);
    expect(byLabel('Stop scanning')).toHaveLength(0);
    await press("Scan the other device's code");
    expect(request).toHaveBeenCalledTimes(2);
    await act(async () => answers[1].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
  });

  it('a camera that could not start, then Scan again and a grant: the scanner shows with no refusal (Q6)', async () => {
    const { answers } = pendingCamera();
    await mount();
    await press("Scan the other device's code");
    await act(async () => answers[0].resolve('granted'));
    await act(async () => scanner.props!.onCameraError!());
    expect(textOf('Pairing refused')).toEqual([`Not paired: ${CAMERA_UNAVAILABLE}`]);
    await press("Scan the other device's code");
    await act(async () => answers[1].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    expect(byLabel('Pairing refused')).toHaveLength(0);
  });

  it('a rejected payload stays said when the camera then gives a scanner (Q6)', async () => {
    const { answers } = pendingCamera();
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('PayloadRejected');
    });
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(textOf('Pairing refused')).toEqual(['Not paired: PayloadRejected']);
    await press("Scan the other device's code");
    await act(async () => answers[0].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    expect(textOf('Pairing refused')).toEqual(['Not paired: PayloadRejected']);
  });

  it('a camera request that fails is said, and Scan asks again afterwards', async () => {
    const { request, answers } = pendingCamera();
    await mount();
    await press("Scan the other device's code");
    await act(async () => answers[0].reject(new Error('no activity')));
    expect(textOf('Pairing refused')).toEqual([`Not paired: ${CAMERA_UNAVAILABLE}`]);
    await press("Scan the other device's code");
    expect(request).toHaveBeenCalledTimes(2);
    await act(async () => answers[1].resolve('granted'));
    expect(byLabel('Stop scanning')).toHaveLength(1);
    expect(byLabel('Pairing refused')).toHaveLength(0); // Q6.
  });

  it('a Scan press saved before a typed pairing ended asks nothing after it (the scanner was never on)', async () => {
    const { request } = pendingCamera();
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    const savedScan = pressableOf("Scan the other device's code");
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(byLabel('Pairing ended')).toHaveLength(1);
    await act(async () => savedScan());
    expect(request).not.toHaveBeenCalled();
  });

  it('a camera refused after a typed pairing ended does not replace its reason', async () => {
    const { answers } = pendingCamera();
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    await press("Scan the other device's code");
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    await act(async () => answers[0].resolve('denied'));
    expect(textOf('Pairing refused')).toEqual(['Not paired: Pairing: cannot store']);
  });

  it('a camera answered after the pairing completed by typing turns no scanner on', async () => {
    const { answers } = pendingCamera();
    await mount();
    await press("Scan the other device's code");
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    await act(async () => answers[0].resolve('granted'));
    expect(text(root.container)).toContain('Paired.');
    expect(byLabel('QR scanner')).toHaveLength(0);
    expect(scanner.props).toBeUndefined();
  });
});

describe('the field for the other device\'s text (R1)', () => {
  it('offers no copy, cut or paste menu, and asks the keyboard to add nothing', async () => {
    await mount();
    const [field] = byLabel(TYPED);
    expect(field.props).toMatchObject({
      contextMenuHidden: true,
      autoCapitalize: 'none',
      autoCorrect: false,
      spellCheck: false,
      autoComplete: 'off',
      importantForAutofill: 'no',
    });
    expect(field.props.secureTextEntry).toBeFalsy();
  });

  it('on Android asks for the input type keyboards honour for "no suggestions" (C14)', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    await mount();
    const [field] = byLabel(TYPED);
    expect(field.props.keyboardType).toBe('visible-password');
    expect(field.props.contextMenuHidden).toBe(true);
  });
});

describe('Cancel ends the ceremony at once, before the screen goes (Q3), and its code with it (S1)', () => {
  /** What shows once the person ended the pairing: why and the way out; no code, no input. */
  function cancelledView() {
    expect(textOf('Pairing ended')).toHaveLength(1);
    expect(textOf('Pairing refused')).toEqual(['Pairing cancelled.']);
    for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
    expect(byLabel('Cancel pairing')).toHaveLength(1);
  }

  it('a scan, a typed Pair press and a text change saved before Cancel, delivered after it but before unmounting, do nothing; the ceremony is cancelled once, before going back; the code and the input go at once', async () => {
    await mount();
    await press("Scan the other device's code");
    const { onScan } = scanner.props!;
    await type(TYPED, 'ab');
    const savedPair = pressableOf('Pair with typed text');
    const { onChangeText } = byLabel(TYPED)[0].props;
    await press('Cancel pairing');
    expect(CANCELLED).toBe('Pairing cancelled.');
    expect(goBack).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1); // Now, not at unmount.
    expect(node.pairingCancel.mock.invocationCallOrder[0]).toBeLessThan(goBack.mock.invocationCallOrder[0]);
    cancelledView(); // The camera is let go at once, and the code withdrawn (S1).
    await act(async () => onScan(new Uint8Array([9])));
    await act(async () => savedPair());
    await act(async () => onChangeText('cd'));
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    expect(text(root.container)).not.toContain('Paired.');
    cancelledView(); // The late edit brought no field back.
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1); // Not again on leaving.
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
  });

  it('the effect run again after Cancel, before the screen goes, starts no other ceremony and shows no code (S1)', async () => {
    const view = (mode: 'visible' | 'hidden') => (
      <Activity mode={mode}>
        <PairScreen {...props()} />
      </Activity>
    );
    root = createRoot();
    roots.push(root);
    await act(async () => root.render(view('visible')));
    await press('Cancel pairing');
    cancelledView();
    await act(async () => root.render(view('hidden')));
    await act(async () => root.render(view('visible')));
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    cancelledView();
  });

  it("a Cancel made for an earlier ceremony, delivered after the effect ran again, does nothing: no navigation, nothing more cancelled, and the new ceremony still completes; a Cancel pressed again does nothing either (S2)", async () => {
    const view = (mode: 'visible' | 'hidden') => (
      <Activity mode={mode}>
        <PairScreen {...props()} />
      </Activity>
    );
    root = createRoot();
    roots.push(root);
    await act(async () => root.render(view('visible')));
    const oldCancel = pressableOf('Cancel pairing');
    await act(async () => root.render(view('hidden')));
    await act(async () => root.render(view('visible')));
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1); // offer-1, by the effect's cleanup.
    await act(async () => oldCancel());
    expect(goBack).not.toHaveBeenCalled();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText.mock.calls).toEqual([['typed-for-offer-2']]);
    expect(text(root.container)).toContain('Paired.');
  });

  it('the same Cancel delivered twice goes back once and cancels once (S2)', async () => {
    await mount();
    const savedCancel = pressableOf('Cancel pairing');
    await act(async () => savedCancel());
    await act(async () => savedCancel());
    expect(goBack).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a Scan press saved before Cancel asks nothing after it', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    const request = jest.spyOn(rn.PermissionsAndroid, 'request').mockResolvedValue('granted' as never);
    await mount();
    const savedScan = pressableOf("Scan the other device's code");
    await press('Cancel pairing');
    await act(async () => savedScan());
    expect(request).not.toHaveBeenCalled();
  });

  it("a failure ends and cancels the ceremony at once; the ended screen's Cancel only goes back: nothing more is cancelled", async () => {
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(byLabel('Pairing ended')).toHaveLength(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    await press('Cancel pairing');
    expect(goBack).toHaveBeenCalledTimes(1);
    await act(async () => removing!());
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });
});

describe('leaving by the header or Android Back ends the ceremony before the screen goes (S3)', () => {
  it('a route removal, then a scan and a Pair press saved before it, delivered before unmounting: nothing completes; cancelled once, at the removal; no code shown', async () => {
    await mount();
    expect(addListener.mock.calls.map(([event]) => event)).toEqual(['beforeRemove']);
    await press("Scan the other device's code");
    const { onScan } = scanner.props!;
    await type(TYPED, 'ab');
    const savedPair = pressableOf('Pair with typed text');
    const savedCancel = pressableOf('Cancel pairing');
    await act(async () => removing!()); // React Navigation: the Pair route is about to go.
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    await act(async () => onScan(new Uint8Array([9])));
    await act(async () => savedPair());
    await act(async () => savedCancel());
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    expect(goBack).not.toHaveBeenCalled(); // The navigator is already leaving; Cancel adds nothing.
    expect(textOf('Pairing refused')).toEqual(['Pairing cancelled.']);
    for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
    await leave();
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
  });

  it('a route removal once paired keeps the paired screen as it is, and cancels nothing', async () => {
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    await act(async () => removing!());
    expect(text(root.container)).toContain('Paired. Let the other device read this offer before leaving.');
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    await leave();
    expect(node.pairingCancel).not.toHaveBeenCalled();
  });

  it('a screen still going away does not cancel a ceremony started after it (the node holds one at a time)', async () => {
    await mount();
    const first = root;
    await act(async () => removing!()); // The first visit is leaving, its route removed; it is not unmounted yet.
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    await mount(); // A new visit starts its ceremony meanwhile.
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    roots = roots.filter((x) => x !== first);
    await act(async () => first.unmount()); // The first one goes now.
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText.mock.calls).toEqual([['typed-for-offer-2']]);
  });
});

describe('a ceremony replaced while its screen is still mounted ends there too (T3)', () => {
  it('a second Pair screen starts B while A is still mounted: A shows only that it ended, with no code or input; B completes; A going sends no cancellation after B started', async () => {
    await mount();
    const first = root;
    await type(TYPED, 'typed-for-offer-1');
    const savedPair = pressableOf('Pair with typed text');
    await mount(); // Another root: B starts with no release of A between them.
    const second = root;
    expect(textOf('Own pairing text')).toEqual(['offer-2']);
    root = first;
    expect(textOf('Pairing refused')).toEqual([REPLACED]);
    for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
    await act(async () => savedPair()); // A's Pair, delivered late: B is not A's.
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    const bStarted = node.pairingStart.mock.invocationCallOrder[1];
    await leave(); // A goes.
    expect(node.pairingCancel.mock.invocationCallOrder.every((order) => order < bStarted)).toBe(true);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    root = second;
    await type(TYPED, 'typed-for-offer-2');
    await press('Pair with typed text');
    expect(node.pairingCompleteText.mock.calls).toEqual([['typed-for-offer-2']]);
    expect(text(root.container)).toContain('Paired. Let the other device read this offer before leaving.');
  });

  it('a second Pair screen asks while A is mounted, and no new pair may be made (the settings cannot be written): A says it ended because another pairing was requested, not that one was started; B says why it did not start; the node started only A (U1)', async () => {
    expect(REPLACED).toBe('Pairing ended: another pairing was requested.');
    await mount();
    const first = root;
    const writeSettings = jest.requireMock<{ writeSettings: jest.Mock<any> }>('../../modules/mdp-platform').writeSettings;
    writeSettings.mockImplementation(() => {
      throw new Error('disk full');
    });
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    setPeerName(9, 'Not saved for B');
    await mount(); // B: refused by the settings gate.
    expect(textOf('Pairing refused')[0]).toMatch(/^Cannot pair now: the settings could not be saved \(disk full\)/);
    expect(byLabel('Own pairing text')).toHaveLength(0);
    root = first;
    expect(textOf('Pairing refused')).toEqual([REPLACED]);
    for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
    expect(node.pairingStart).toHaveBeenCalledTimes(1);
    expect(node.pairingCancel).toHaveBeenCalledTimes(1);
    writeSettings.mockReset();
  });
});

describe('a camera that cannot start (R19)', () => {
  it('stops the scanner and says to type the text', async () => {
    await mount();
    await press("Scan the other device's code");
    expect(scanner.props).toBeDefined();
    await act(async () => scanner.props!.onCameraError!());
    expect(byLabel('Stop scanning')).toHaveLength(0);
    expect(textOf('Pairing refused')).toEqual([`Not paired: ${CAMERA_UNAVAILABLE}`]);
  });

  it('a camera error after a typed pairing ended does not replace its reason (N3)', async () => {
    node.pairingCompleteText.mockImplementationOnce(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    await press("Scan the other device's code");
    const { onCameraError } = scanner.props!;
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    await act(async () => onCameraError!());
    expect(textOf('Pairing refused')).toEqual(['Not paired: Pairing: cannot store']);
  });

  it('a camera permission request that throws says the same', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    jest.spyOn(rn.PermissionsAndroid, 'request').mockRejectedValue(new Error('no activity'));
    await mount();
    await press("Scan the other device's code");
    expect(byLabel('Stop scanning')).toHaveLength(0);
    expect(textOf('Pairing refused')).toEqual([`Not paired: ${CAMERA_UNAVAILABLE}`]);
  });
});

describe('a press delivered after the person left does nothing (X3)', () => {
  it('Save name, enabled and saved once paired, then Back, then the pair removed (its label forgotten), then delivered: no label for it, the settings unchanged, no navigation', async () => {
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text'); // Paired as 4.
    await type('Name for the paired peer', 'Laptop');
    expect(isDisabled(byLabel('Save peer name')[0])).toBe(false);
    const save = pressableOf('Save peer name');
    await leaveByBack();
    // Removed through Chat: the settings without 4, then its removal.
    await act(async () => {
      setSettings(settingsWithout(getState(), 4));
      removePeer(4, true);
    });
    const names = getState().names;
    await act(async () => save());
    expect(getState().names[4]).toBeUndefined();
    expect(getState().names).toBe(names); // Unchanged: nothing for the settings to save.
    expect(goBack).not.toHaveBeenCalled();
  });

  it('every button of the open ceremony, saved while shown and delivered after Back: nothing completes, the camera is not asked (Y5: no permission request on Android), nothing navigates', async () => {
    const rn = jest.requireActual<typeof import('react-native')>('react-native');
    jest.replaceProperty(rn.Platform, 'OS', 'android');
    const request = jest.spyOn(rn.PermissionsAndroid, 'request').mockReturnValue(new Promise(() => {}) as never);
    await mount();
    await type(TYPED, 'ab');
    const buttons = buttonsOf(root.container);
    expect(buttons.map((b) => b.label).sort()).toEqual(['Cancel pairing', 'Pair with typed text', "Scan the other device's code"]);
    visit.focused = false; // The route removed; its ceremony is still open here, so only leaving stops these.
    await act(async () => {
      for (const b of buttons) b.press();
    });
    expect(node.pairingCompleteText).not.toHaveBeenCalled();
    expect(node.pairingCancel).not.toHaveBeenCalled();
    expect(request).not.toHaveBeenCalled();
    expect(scanner.props).toBeUndefined();
    expect(goBack).not.toHaveBeenCalled();
  });

  it('Stop scanning, saved while the scanner is on and delivered after Back: the scanner stays on', async () => {
    await mount();
    await press("Scan the other device's code");
    const stop = pressableOf('Stop scanning');
    visit.focused = false;
    await act(async () => stop());
    expect(byLabel('Stop scanning')).toHaveLength(1); // Still on.
  });

  it("the ended pairing's Cancel, saved while shown and delivered after Back: no navigation", async () => {
    node.pairingCompleteText.mockImplementation(() => {
      throw new Error('Pairing: cannot store');
    });
    await mount();
    await type(TYPED, 'ab');
    await press('Pair with typed text');
    expect(textOf('Pairing ended')).toHaveLength(1);
    const cancel = pressableOf('Cancel pairing');
    visit.focused = false;
    await act(async () => cancel());
    expect(goBack).not.toHaveBeenCalled();
  });
});

// The other case, a screen that has paired, is in
// PairScreen.stopped.render.test.tsx: one screen on one node per case (L10).
describe('a node that stops for good (K9, P2)', () => {
  it('ends a ceremony not completed here: reason, no code, no controls; a scan, camera error, Stop or Scan made before the stop and delivered after it does nothing, and looks up no node', async () => {
    await mount();
    expect(textOf('Own pairing text')).toEqual(['offer-1']);
    await press("Scan the other device's code");
    const { onScan, onCameraError } = scanner.props!;
    const savedStop = pressableOf('Stop scanning');
    await press('Stop scanning');
    const savedScanPress = pressableOf("Scan the other device's code");
    await press("Scan the other device's code");
    const getNode = jest.requireMock<{ getNode: jest.Mock<any> }>('../mdp/runtime').getNode;
    getNode.mockImplementation(() => {
      throw new Error('the node is not running: NotRunning');
    });
    const lookups = getNode.mock.calls.length;
    await act(async () => setNodeError('NotRunning'));
    const ended = () => {
      expect(textOf('Pairing ended')).toHaveLength(1);
      expect(textOf('Pairing refused')).toEqual(['Not paired: the node is not running: NotRunning']);
      for (const gone of [...COMPLETING, 'Own pairing text', 'Own pairing QR code']) expect(byLabel(gone)).toHaveLength(0);
    };
    ended();
    // The second scanner's callbacks, still current when the node stopped, then the first's, and saved presses.
    const { onScan: liveScan, onCameraError: liveError } = scanner.props!;
    for (const late of [() => liveScan(new Uint8Array([7])), () => liveError!(), () => onScan(new Uint8Array([8])), () => onCameraError!(), savedStop, savedScanPress]) {
      await act(async () => late());
    }
    expect(getNode.mock.calls.length).toBe(lookups);
    expect(node.pairingCompleteBytes).not.toHaveBeenCalled();
    ended();
    await press('Cancel pairing');
    expect(goBack).toHaveBeenCalledTimes(1);
  });
});

describe('v2 post-quantum responder answer (Offer -> Answer)', () => {
  it('shows the answer QR code and text when pairingCompleteBytes returns an answer, and names the returned peer', async () => {
    node.pairingCompleteBytes.mockReturnValueOnce({
      peer: 5,
      answer: { payload: new Uint8Array([9, 8]), text: 'answer-1' },
    });
    await mount();
    await press("Scan the other device's code");
    await act(async () => scanner.props!.onScan(new Uint8Array([7])));
    expect(text(root.container)).toContain('Show this Answer code to the other phone to finish pairing.');
    expect(textOf('Pairing answer text')).toEqual(['answer-1']);
    const [shown] = byLabel('Pairing answer QR code').map((found) => {
      let fiber = found.unstable_fiber;
      while (fiber && fiber.memoizedProps?.bytes === undefined) fiber = fiber.return;
      return fiber?.memoizedProps?.bytes as Uint8Array;
    });
    expect(Array.from(shown)).toEqual([9, 8]);
    await act(async () => setSettings(settingsWithout(getState(), 5)));
    await type('Name for the paired peer', 'PeerFive');
    await press('Save peer name');
    expect(getState().names[5]).toBe('PeerFive');
    expect(goBack).toHaveBeenCalledTimes(1);
  });
});

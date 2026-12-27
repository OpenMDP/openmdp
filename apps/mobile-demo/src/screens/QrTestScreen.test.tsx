/**
 * The QR test screen (debug builds) mounted: a camera that cannot start, or
 * a camera permission request that fails or is refused, ends the test scan
 * with a result instead of leaving it waiting (C12); a result comes only
 * from the test scan on now, not from one already stopped (P7); a Scan
 * press made before a test scan was on and stopped asks nothing (Q1), nor
 * one still current when the screen was left (S6); a Decode, Scan or Stop
 * press delivered after the person left does nothing (X2, X3: every screen;
 * Y4: a Stop whose test scan is still on); 256 decoded bytes that are not
 * the test bytes are a FAIL, not a PASS (AD3).
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act } from 'react';
import { createRoot, type Root, type TestInstance } from 'test-renderer';

import { buttonsOf, tapButton } from '../testing/buttons';
import type { ScreenProps } from '../navigation';

import type { QrScannerProps } from '../../modules/mdp-platform';
import { QrTestScreen } from './QrTestScreen';

jest.mock('../../modules/mdp-platform', () => {
  const scanner: { props?: QrScannerProps } = {};
  return {
    scanner,
    decodeQrImage: jest.fn(),
    getPaths: jest.fn(),
    QrScanner: (props: QrScannerProps) => {
      scanner.props = props;
      return null;
    },
  };
});
jest.mock('react-native-safe-area-context', () =>
  jest.requireActual<{ default: object }>('react-native-safe-area-context/jest/mock').default,
);

let root: Root;
let scanner: { props?: QrScannerProps };
let request: jest.Spied<typeof import('react-native').PermissionsAndroid.request>;
/** Whether the screen is shown, as React Navigation reports it at a press (`navigation.isFocused()`). */
let focused: boolean;
const props = { navigation: { isFocused: () => focused }, route: { key: 'QrTest', name: 'QrTest' } } as unknown as ScreenProps<'QrTest'>;

beforeEach(async () => {
  const rn = jest.requireActual<typeof import('react-native')>('react-native');
  jest.replaceProperty(rn.Platform, 'OS', 'android'); // Debug builds, on Android.
  request = jest.spyOn(rn.PermissionsAndroid, 'request').mockResolvedValue(rn.PermissionsAndroid.RESULTS.GRANTED);
  scanner = jest.requireMock<{ scanner: typeof scanner }>('../../modules/mdp-platform').scanner;
  scanner.props = undefined;
  focused = true;
  root = createRoot();
  await act(async () => root.render(<QrTestScreen {...props} />));
});

afterEach(async () => {
  await act(async () => root.unmount());
  jest.restoreAllMocks();
});

const byLabel = (label: string): TestInstance[] =>
  root.container.queryAll((i) => i.props.accessibilityLabel === label, { matchDeepestOnly: true });

function text(n: TestInstance | string): string {
  return typeof n === 'string' ? n : n.children.map(text).join('');
}

const tap = (label: string) => tapButton(byLabel(label)[0], label);

describe('QR test scan (C12)', () => {
  it('a camera that cannot start ends the scan with a result', async () => {
    await tap('Scan a test code');
    expect(byLabel('Stop test scan')).toHaveLength(1);
    await act(async () => scanner.props!.onCameraError!());
    expect(byLabel('Stop test scan')).toHaveLength(0);
    expect(byLabel('QR test result').map(text)).toEqual(['camera: unavailable']);
  });

  it('a refused permission says so', async () => {
    request.mockResolvedValue('denied');
    await tap('Scan a test code');
    expect(byLabel('Stop test scan')).toHaveLength(0);
    expect(byLabel('QR test result').map(text)).toEqual(['camera: permission not given']);
  });

  it('a permission request that fails says why, and does not escape', async () => {
    request.mockRejectedValue(new Error('no activity'));
    await tap('Scan a test code');
    expect(byLabel('QR test result').map(text)).toEqual(['camera: no activity']);
  });
});

describe('the test image verdict (AD3)', () => {
  it('256 decoded bytes that are not exactly 0x00..0xFF (each with its low bit flipped) fail: a length-preserving decoder error is not a PASS', async () => {
    const platform = jest.requireMock<{ getPaths: jest.Mock<any>; decodeQrImage: jest.Mock<any> }>('../../modules/mdp-platform');
    platform.getPaths.mockReturnValue({ settingsDir: '/settings' });
    platform.decodeQrImage.mockReturnValueOnce(Uint8Array.from({ length: 256 }, (_, i) => i ^ 1));
    await tap('Decode test image');
    expect(platform.decodeQrImage).toHaveBeenLastCalledWith('/settings/qr-test.png');
    expect(byLabel('QR test result').map(text)).toEqual(['image: FAIL: 256 bytes, not the test bytes']);
  });
});

describe('a result comes only from the test scan on now (P7)', () => {
  it("a stopped scan's late scan does not replace a decoded image's result; after Scan again, its camera error and Stop do nothing; the current scan's result shows", async () => {
    const platform = jest.requireMock<{ getPaths: jest.Mock<any>; decodeQrImage: jest.Mock<any> }>('../../modules/mdp-platform');
    platform.getPaths.mockReturnValue({ settingsDir: '/settings' });
    platform.decodeQrImage.mockReturnValue(null);
    await tap('Scan a test code');
    const { onScan: oldScan, onCameraError: oldError } = scanner.props!;
    let fiber = byLabel('Stop test scan')[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    const oldStop = fiber!.memoizedProps.onPress as () => void;
    await tap('Stop test scan');
    await tap('Decode test image');
    const decoded = ['image: no QR code that is one byte segment and nothing else found'];
    expect(byLabel('QR test result').map(text)).toEqual(decoded);
    await act(async () => oldScan(new Uint8Array([1, 2])));
    expect(byLabel('QR test result').map(text)).toEqual(decoded);
    await tap('Scan a test code');
    await act(async () => oldError!());
    await act(async () => oldStop());
    expect(byLabel('Stop test scan')).toHaveLength(1);
    expect(byLabel('QR test result').map(text)).toEqual(decoded);
    await act(async () => scanner.props!.onScan(Uint8Array.from({ length: 256 }, (_, i) => i)));
    expect(byLabel('QR test result').map(text)).toEqual(['camera: PASS: 256 bytes, exactly 0x00..0xFF']);
  });

  it('a second Scan while the camera question is open asks nothing; its one answer turns one test scan on', async () => {
    let answer!: (value: string) => void;
    request.mockReturnValue(new Promise((resolve) => (answer = resolve)) as never);
    let fiber = byLabel('Scan a test code')[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    const savedScan = fiber!.memoizedProps.onPress as () => void;
    await tap('Scan a test code');
    await act(async () => savedScan());
    expect(request).toHaveBeenCalledTimes(1);
    await act(async () => answer('granted'));
    expect(byLabel('Stop test scan')).toHaveLength(1);
  });
  it('a Scan press saved before a test scan was on and stopped asks nothing, nor after leaving; one pressed since does (Q1)', async () => {
    let fiber = byLabel('Scan a test code')[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    const savedScan = fiber!.memoizedProps.onPress as () => void;
    await act(async () => savedScan());
    expect(byLabel('Stop test scan')).toHaveLength(1);
    await tap('Stop test scan');
    await act(async () => savedScan());
    expect(request).toHaveBeenCalledTimes(1);
    expect(byLabel('Stop test scan')).toHaveLength(0);
    await tap('Scan a test code');
    expect(request).toHaveBeenCalledTimes(2);
    expect(byLabel('Stop test scan')).toHaveLength(1);
    // A Scan shown after the second scan stopped is current until the screen goes; after leaving, it asks nothing (S6).
    await tap('Stop test scan');
    fiber = byLabel('Scan a test code')[0].unstable_fiber;
    while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
    const savedSince = fiber!.memoizedProps.onPress as () => void;
    await act(async () => root.unmount());
    await act(async () => savedSince());
    expect(request).toHaveBeenCalledTimes(2);
    root = createRoot(); // For afterEach.
  });
});

describe('a press delivered after the person left (X2, X3: every screen)', () => {
  it('Decode test image and Scan a test code, saved while shown: no image is decoded, the camera is not asked, no result shows', async () => {
    const buttons = buttonsOf(root.container);
    expect(buttons.map((b) => b.label)).toEqual(['Decode test image', 'Scan a test code']);
    const decodeQrImage = jest.requireMock<{ decodeQrImage: jest.Mock }>('../../modules/mdp-platform').decodeQrImage;
    const decoded = decodeQrImage.mock.calls.length;
    focused = false; // Back: the route removed; the screen not yet gone.
    await act(async () => {
      for (const b of buttons) b.press();
    });
    expect(decodeQrImage).toHaveBeenCalledTimes(decoded);
    expect(request).not.toHaveBeenCalled();
    expect(byLabel('QR test result')).toHaveLength(0);
    expect(byLabel('Stop test scan')).toHaveLength(0);
  });

  it('Stop test scan, saved while the test scan is on and still current, delivered after Back: the test scan stays on (Y4)', async () => {
    await tap('Scan a test code');
    const stop = buttonsOf(root.container).find((b) => b.label === 'Stop test scan')!.press;
    focused = false; // Back: the route removed; the screen not yet gone.
    await act(async () => {
      stop();
    });
    expect(byLabel('Stop test scan')).toHaveLength(1);
    expect(scanner.props).toBeDefined();
  });
});

/**
 * `useScanner` mounted in a probe (test-renderer): what the hook itself
 * decides, with nothing of a screen between it and the test. A camera
 * answered after the screen's own check turned false shows no scanner and
 * says nothing (Q5); a Scan made before a scanner was on and turned off
 * again asks nothing, and one made since does (Q1); an effect run again
 * (Fast Refresh; here an `Activity` hidden and shown, the hook still
 * mounted) turns the scanner off, and its instance's callbacks no longer
 * act.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { act, Activity } from 'react';
import { createRoot, type Root } from 'test-renderer';

import { useScanner } from './scanner';

let root: Root | undefined;
let request: jest.Spied<typeof import('react-native').PermissionsAndroid.request>;
let answers: ((value: string) => void)[];
/** The hook as the probe's last render returned it. */
let scanner: ReturnType<typeof useScanner>;

/** Hands each render's hook to `seen`. */
function Probe({ seen }: { seen: (s: ReturnType<typeof useScanner>) => void }) {
  seen(useScanner());
  return null;
}

beforeEach(async () => {
  const rn = jest.requireActual<typeof import('react-native')>('react-native');
  jest.replaceProperty(rn.Platform, 'OS', 'android');
  answers = [];
  request = jest
    .spyOn(rn.PermissionsAndroid, 'request')
    .mockImplementation(() => new Promise((resolve) => answers.push(resolve)) as never);
  root = createRoot();
  await act(async () => root!.render(<Probe seen={(s) => (scanner = s)} />));
});

afterEach(async () => {
  if (root) await act(async () => root!.unmount());
  root = undefined;
  jest.restoreAllMocks();
});

describe("the screen's check, asked again when the camera answers (Q5)", () => {
  it('the instance still held, but may() now false: a grant shows no scanner, before any cleanup, and nothing is said', async () => {
    let allowed = true;
    const denied = jest.fn();
    const failed = jest.fn();
    const granted = jest.fn();
    let asked!: Promise<void>;
    await act(async () => {
      asked = scanner.start(() => allowed, denied, failed, granted);
    });
    expect(request).toHaveBeenCalledTimes(1);
    allowed = false; // As a node that stopped for good, with the token still current.
    await act(async () => {
      answers[0]('granted');
      await asked;
    });
    expect(scanner.on).toBeUndefined();
    expect(denied).not.toHaveBeenCalled();
    expect(failed).not.toHaveBeenCalled();
    expect(granted).not.toHaveBeenCalled();
    expect(root).toBeDefined(); // Still mounted: no cleanup has run.
    // The instance is let go: once may() allows again, a Scan asks.
    allowed = true;
    await act(async () => {
      void scanner.start(() => allowed, denied, failed, granted);
    });
    expect(request).toHaveBeenCalledTimes(2);
  });

  it('the same with may() still true: the scanner shows, and the grant is said', async () => {
    const granted = jest.fn();
    await act(async () => {
      const asked = scanner.start(() => true, jest.fn(), jest.fn(), granted);
      answers[0]('granted');
      await asked;
    });
    expect(scanner.on).toBeDefined();
    expect(granted).toHaveBeenCalledTimes(1);
  });
});

describe('a Scan belongs to the time off it was shown in (Q1)', () => {
  it('old Scan, grant, Stop, the old Scan again: one camera request, no scanner; a Scan made since asks and turns it on', async () => {
    const oldStart = scanner.start;
    await act(async () => {
      const asked = oldStart(() => true, jest.fn(), jest.fn());
      answers[0]('granted');
      await asked;
    });
    expect(scanner.on).toBeDefined();
    await act(async () => scanner.off());
    expect(scanner.on).toBeUndefined();
    await act(async () => {
      await oldStart(() => true, jest.fn(), jest.fn());
    });
    expect(request).toHaveBeenCalledTimes(1);
    expect(scanner.on).toBeUndefined();
    await act(async () => {
      const asked = scanner.start(() => true, jest.fn(), jest.fn());
      answers[1]('granted');
      await asked;
    });
    expect(request).toHaveBeenCalledTimes(2);
    expect(scanner.on).toBeDefined();
  });

  it('a refused camera turned nothing on: the same Scan may ask again', async () => {
    const denied = jest.fn();
    const sameStart = scanner.start;
    await act(async () => {
      const asked = sameStart(() => true, denied, jest.fn());
      answers[0]('denied');
      await asked;
    });
    expect(denied).toHaveBeenCalledTimes(1);
    await act(async () => {
      const asked = sameStart(() => true, jest.fn(), jest.fn());
      answers[1]('granted');
      await asked;
    });
    expect(request).toHaveBeenCalledTimes(2);
    expect(scanner.on).toBeDefined();
  });

  it('after leaving, a Scan shown before asks nothing', async () => {
    const oldStart = scanner.start;
    await act(async () => root!.unmount());
    root = undefined;
    await act(async () => {
      await oldStart(() => true, jest.fn(), jest.fn());
    });
    expect(request).not.toHaveBeenCalled();
  });
});

describe('an effect run again turns the scanner off (the hook stays mounted)', () => {
  it('a scanner on, then the effect run again: off, and its token no longer held', async () => {
    const view = (mode: 'visible' | 'hidden') => (
      <Activity mode={mode}>
        <Probe seen={(s) => (scanner = s)} />
      </Activity>
    );
    await act(async () => root!.render(view('visible')));
    await act(async () => {
      void scanner.start(() => true, jest.fn(), jest.fn());
    });
    await act(async () => answers[0]('granted'));
    const on = scanner.on;
    expect(on).toBeDefined();
    expect(scanner.owns(on)).toBe(true);
    await act(async () => root!.render(view('hidden')));
    await act(async () => root!.render(view('visible')));
    expect(scanner.on).toBeUndefined();
    expect(scanner.owns(on)).toBe(false);
  });

  it('a camera question dropped by the effect run again, or by off(), and answered after: no scanner, though may() still allows', async () => {
    const view = (mode: 'visible' | 'hidden') => (
      <Activity mode={mode}>
        <Probe seen={(s) => (scanner = s)} />
      </Activity>
    );
    await act(async () => root!.render(view('visible')));
    const granted = jest.fn();
    await act(async () => {
      void scanner.start(() => true, jest.fn(), jest.fn(), granted);
    });
    await act(async () => root!.render(view('hidden')));
    await act(async () => root!.render(view('visible')));
    await act(async () => answers[0]('granted'));
    expect(scanner.on).toBeUndefined();
    await act(async () => {
      void scanner.start(() => true, jest.fn(), jest.fn(), granted);
    });
    expect(request).toHaveBeenCalledTimes(2);
    await act(async () => scanner.off());
    await act(async () => answers[1]('granted'));
    expect(scanner.on).toBeUndefined();
    expect(granted).not.toHaveBeenCalled();
  });
});

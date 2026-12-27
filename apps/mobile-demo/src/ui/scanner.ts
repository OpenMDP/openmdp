/**
 * The camera scanner of one screen (Pair, QR test): one instance at a time,
 * each a token of its own. The token is taken when the camera is asked for,
 * and set and cleared at once (a ref, not the next render). So:
 * - a second Scan while the camera question is open asks nothing;
 * - an answer, a scan, a camera error or a Stop made for an instance that
 *   was turned off since (Stop, a camera error, leaving the screen or the
 *   view of a ceremony, or an effect run again) does nothing: every
 *   scanner callback asks `owns` first.
 * The screen's own check (`may`: for Pair, that the ceremony is still the
 * one held and open) is asked before the camera is asked for and again
 * when it answers.
 *
 * A Scan press belongs to the time the scanner was off when its button was
 * shown (`period`): each turning off (Stop, a camera error, leaving the
 * screen, an effect run again) starts a new one. So a press made before
 * a scanner was on and turned off again asks nothing: only a press made
 * since can turn the camera on again. A refused or failed camera question
 * turned nothing on: Scan, also as pressed before, may ask again.
 */
import { useEffect, useRef, useState } from 'react';
import { PermissionsAndroid, Platform } from 'react-native';

export function useScanner() {
  const current = useRef<object>(undefined);
  /** The scanner shown now (its token), or `undefined`: off, or the camera not answered yet. */
  const [on, setOn] = useState<object>();
  /** The time off that this render's Scan belongs to; `periodNow`, set at once, is the one now. */
  const [period, setPeriod] = useState<object>(() => ({}));
  const periodNow = useRef(period);

  // Leaving the screen, or an effect run again, turns it off: nothing made for it acts after.
  useEffect(
    () => () => {
      current.current = undefined;
      setOn(undefined);
      periodNow.current = {};
      setPeriod(periodNow.current);
    },
    [],
  );

  /** Turns the scanner off, or drops an open camera question (its answer then does nothing); a new time off starts. */
  const off = () => {
    current.current = undefined;
    setOn(undefined);
    periodNow.current = {};
    setPeriod(periodNow.current);
  };

  /** Whether `by` is the instance held now (shown, or asking for the camera). */
  const owns = (by: object | undefined) => by !== undefined && current.current === by;

  /**
   * Asks for the camera and, if allowed, shows a new scanner (and says so:
   * `granted`). Nothing if `may()` says no, the scanner was turned off since
   * this Scan was shown, or an instance is already held (shown, or asking).
   * On the answer, nothing if the instance was turned off meanwhile or
   * `may()` now says no; a refusal (`denied`) or a failed request (`failed`)
   * is said only then.
   */
  const start = async (may: () => boolean, denied: () => void, failed: (e: unknown) => void, granted?: () => void) => {
    if (!may() || period !== periodNow.current || current.current) return;
    const by = {};
    current.current = by;
    let answer: 'granted' | 'denied' | { failed: unknown };
    try {
      answer =
        Platform.OS !== 'android' ||
        (await PermissionsAndroid.request(PermissionsAndroid.PERMISSIONS.CAMERA)) === PermissionsAndroid.RESULTS.GRANTED
          ? 'granted'
          : 'denied';
    } catch (e) {
      answer = { failed: e };
    }
    if (!owns(by)) return; // Turned off meanwhile.
    if (!may()) {
      current.current = undefined;
      return;
    }
    if (answer === 'granted') {
      setOn(by);
      granted?.();
      return;
    }
    current.current = undefined;
    if (answer === 'denied') denied();
    else failed(answer.failed);
  };

  return { on, owns, off, start };
}

/**
 * For the mounted tests only: a button found by its label, read and tapped
 * as on the device. A tap reaches the button's `onPress` only if the
 * `Pressable` itself is enabled (its own `disabled` prop, which is what
 * stops a real tap); its accessibility state must say the same, or the test
 * fails, since QA reads that state.
 */
import { act } from 'react';
import type { TestInstance } from 'test-renderer';

type Fiber = { memoizedProps?: Record<string, unknown>; return?: Fiber | null };

/** The props of the nearest component above `found` that takes `onPress`: the `Pressable`. */
function pressable(found: TestInstance): Record<string, unknown> {
  let fiber = found.unstable_fiber as Fiber | null | undefined;
  while (fiber && typeof fiber.memoizedProps?.onPress !== 'function') fiber = fiber.return;
  if (!fiber?.memoizedProps) throw new Error(`${String(found.props.accessibilityLabel)} is not tappable`);
  return fiber.memoizedProps;
}

/** Whether the button is disabled; its `Pressable` and its accessibility state must agree. */
export function isDisabled(found: TestInstance): boolean {
  const said = found.props.accessibilityState?.disabled === true;
  const real = pressable(found).disabled === true;
  if (said !== real) {
    throw new Error(`${String(found.props.accessibilityLabel)}: accessibility state disabled ${said}, Pressable disabled ${real}`);
  }
  return real;
}

/** A tap: refused on a disabled button, as the device refuses it. */
export async function tapButton(found: TestInstance | undefined, label = '') {
  if (!found) throw new Error(`nothing labelled ${label}`);
  if (isDisabled(found)) throw new Error(`${String(found.props.accessibilityLabel)} is disabled`);
  const onPress = pressable(found).onPress as () => unknown;
  await act(async () => {
    await onPress();
  });
}

/**
 * Every button on screen now (rows too), by label, each with the handler it
 * has now: to call later, as a press already on its way would be.
 */
export function buttonsOf(container: TestInstance): { label: string; press: () => unknown }[] {
  return container
    .queryAll((i) => i.props.accessibilityRole === 'button', { matchDeepestOnly: true })
    .map((found) => ({ label: String(found.props.accessibilityLabel), press: pressable(found).onPress as () => unknown }));
}

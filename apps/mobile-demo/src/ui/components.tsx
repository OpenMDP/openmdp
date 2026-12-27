/**
 * The few building blocks every screen uses. Minimal styling: legible, no more.
 *
 * Accessibility labels are what UI tests find elements by: React Native's `testID` does not reach Android's resource-id, so
 * every tappable element and every screen title carries an
 * `accessibilityLabel`, unique among what is on screen at the same time.
 */
import { type ComponentRef, type ReactNode, type RefObject, useEffect, useRef, useState } from 'react';
import { Keyboard, Pressable, ScrollView, StyleSheet, Text, TextInput, type TextInputProps, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

/**
 * A screen: a title only this screen renders, then scrolling content. A
 * `footer` (the Chat screen's input and Send button) stays below the
 * scrolling part and above the keyboard while the keyboard shows.
 */
export function Screen({
  title,
  label,
  footer,
  children,
}: {
  title: string;
  label: string;
  footer?: ReactNode;
  children: ReactNode;
}) {
  const body = useRef<ComponentRef<typeof View>>(null);
  const covered = useKeyboardOverlap(body, footer !== undefined);
  return (
    <SafeAreaView style={styles.screen} edges={['bottom', 'left', 'right']}>
      <View ref={body} style={[styles.screen, { paddingBottom: covered }]}>
        <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
          <Text style={styles.title} accessibilityRole="header" accessibilityLabel={label}>
            {title}
          </Text>
          {children}
        </ScrollView>
        {footer !== undefined && <View style={styles.footer}>{footer}</View>}
      </View>
    </SafeAreaView>
  );
}

/**
 * How much of the view the keyboard covers, while it shows. Measured, not
 * taken from the keyboard's height: on Android 15+ the app draws edge to
 * edge and the window is not resized for the keyboard (`adjustResize` has
 * no effect), so the content must make room itself; where the window is
 * resized, the view ends above the keyboard and nothing is covered. The
 * view's own padding does not move its frame, so measuring again is stable.
 */
function useKeyboardOverlap(view: RefObject<ComponentRef<typeof View> | null>, enabled: boolean): number {
  const [covered, setCovered] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    const shown = Keyboard.addListener('keyboardDidShow', ({ endCoordinates }) => {
      view.current?.measureInWindow((_x, y, _width, height) =>
        setCovered(Math.max(0, y + height - endCoordinates.screenY)),
      );
    });
    const hidden = Keyboard.addListener('keyboardDidHide', () => setCovered(0));
    return () => {
      shown.remove();
      hidden.remove();
    };
  }, [view, enabled]);
  return covered;
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <View style={styles.section}>
      <Text style={styles.sectionTitle}>{title}</Text>
      {children}
    </View>
  );
}

export function Button({
  title,
  label,
  onPress,
  disabled,
}: {
  title: string;
  /** Unique on screen; QA taps by it. */
  label: string;
  onPress: () => void;
  disabled?: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ disabled: !!disabled }}
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [styles.button, pressed && styles.buttonPressed, disabled && styles.buttonDisabled]}
    >
      <Text style={styles.buttonText}>{title}</Text>
    </Pressable>
  );
}

/**
 * A screen's press handlers, made to act only while the screen is shown: a
 * press delivered after the person left (Back, by the header's arrow or
 * Android's, or another screen opened on top) does nothing. Shown is the
 * focus state React Navigation has at the press (`navigation.isFocused()`,
 * what `useIsFocused` renders from): Back removes the route from the
 * navigator's state at once, so it is false from then on, also before the
 * screen unmounts. Only the start of a press is checked: what a press began
 * while shown (a file the person picked) goes on after they leave.
 *
 * `current`, read at the press too: whether what the screen or row was made
 * for is still there (a pair, by its `PairRef`; an introduction still
 * listed). A press for one that is gone does nothing, also while shown.
 */
export function whileShown(navigation: { isFocused(): boolean }, current: () => boolean = () => true) {
  return <A extends unknown[], R>(press: (...args: A) => R) =>
    (...args: A): R | undefined =>
      navigation.isFocused() && current() ? press(...args) : undefined;
}

/** A tappable row, such as a peer in a list. */
export function Row({ label, onPress, children }: { label: string; onPress: () => void; children: ReactNode }) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      onPress={onPress}
      style={({ pressed }) => [styles.row, pressed && styles.buttonPressed]}
    >
      {children}
    </Pressable>
  );
}

/** A text input. `label` is required: placeholders alone are not reliable QA targets. */
export function Field({ label, ...props }: TextInputProps & { label: string }) {
  return <TextInput accessibilityLabel={label} style={styles.input} placeholderTextColor="#888" {...props} />;
}

/** A line of text. `label` only where QA reads the text by it (not tappable). */
export function Line({ children, muted, label }: { children: ReactNode; muted?: boolean; label?: string }) {
  return (
    <Text style={muted ? styles.muted : styles.text} accessibilityLabel={label}>
      {children}
    </Text>
  );
}

export function ButtonRow({ children }: { children: ReactNode }) {
  return <View style={styles.buttonRow}>{children}</View>;
}

const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#fff' },
  content: { padding: 16, gap: 12 },
  footer: { paddingHorizontal: 16, paddingVertical: 8, gap: 8, borderTopWidth: 1, borderColor: '#ddd' },
  title: { fontSize: 22, fontWeight: '600' },
  section: { gap: 6 },
  sectionTitle: { fontSize: 16, fontWeight: '600', marginTop: 8 },
  text: { fontSize: 15, color: '#111' },
  muted: { fontSize: 13, color: '#666' },
  button: { backgroundColor: '#1f4e79', paddingVertical: 10, paddingHorizontal: 14, borderRadius: 6 },
  buttonPressed: { opacity: 0.7 },
  buttonDisabled: { backgroundColor: '#999' },
  buttonText: { color: '#fff', fontSize: 15, textAlign: 'center' },
  buttonRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  row: { borderWidth: 1, borderColor: '#ddd', borderRadius: 6, padding: 12, gap: 2 },
  input: { borderWidth: 1, borderColor: '#aaa', borderRadius: 6, padding: 10, fontSize: 15, color: '#111' },
});

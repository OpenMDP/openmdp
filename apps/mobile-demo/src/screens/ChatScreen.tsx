/**
 * Chat: the lines exchanged with one peer, in the order they reached this
 * screen, and a box to send one. History is memory only.
 *
 * Arrival order, not sending order: a line deposited with a holder can
 * arrive after lines sent later (core-api.md, "Sending"), so each line
 * carries its own marker. How a received line came (direct, forwarded, held)
 * is inferred by the node from where the packet came from, not reported by
 * the core (core-api.md, gap V1), and is labelled so.
 *
 * "Remove pair" erases the pair from this device, after a confirmation: the
 * way out of a pair that can never confirm, such as one made from a payload
 * typed with a changed character (spec 01's text form has no check value).
 * The settings without its name and holder choices are saved first; if they
 * cannot be, nothing is removed (a new pair could take its number, and the
 * saved name with it).
 *
 * The file bearer (spec 06, "A file"), for a peer with no session: "Write as
 * file" seals the typed line and hands the packet to the share sheet as one
 * file with a random name (any file mover will do: a datagram file may cross
 * a network, unlike a pairing payload); "Open file" picks a file and hands
 * its bytes to the node. A file opens once; its line then shows here like any
 * received line, marked `file` (known, not inferred). If the node gives no
 * answer (`Busy`), the file may or may not have opened, and only that is
 * said. With a current session the node refuses (`CurrentSession`): nothing
 * is sealed or sent, and the line stays in the input; "Send" offers it on
 * the session. While a file is
 * being opened, "Open file" and "Write as file" wait: one file operation at a
 * time, so only its own result shows. The read goes on if the person leaves
 * Chat, so the wait is the store's (`openingFile`), not one visit's. A file
 * operation's failure shows apart from a send's or a removal's, and neither
 * clears the other.
 *
 * Every press acts only while this screen is shown (`whileShown`): a Send,
 * Open file, Write as file or Remove delivered after the person left starts
 * nothing. A file picked before they left is still handed to the node.
 *
 * The screen is for one pair (`PairRef`, from the Peers row that opened it),
 * not for a number. Once that pair is removed, the screen says so, shows
 * nothing of whatever pair has the number now, and every press, even one
 * already on its way, acts on nothing.
 */
import { useMemo, useRef, useState } from 'react';
import { Alert } from 'react-native';

import { pickFile, shareDatagram } from '../../modules/mdp-platform';
import { getNode } from '../mdp/runtime';
import type { PeerHandle } from '../mdp/types';
import type { ScreenProps } from '../navigation';
import { forgetPeer } from '../state/settings';
import {
  addFileLine,
  addOutgoingLine,
  type ChatLine,
  getState,
  isCurrent,
  pathNow,
  peerName,
  removePeer,
  setOpeningFile,
  useAppState,
  viaText,
} from '../state/store';
import { Button, ButtonRow, Field, Line, Screen, Section, whileShown } from '../ui/components';

const NO_LINES: ChatLine[] = [];

export function ChatScreen({ navigation, route }: ScreenProps<'Chat'>) {
  const pair = route.params;
  const { peer } = pair;
  const here = useAppState((s) => isCurrent(pair, s));
  const status = useAppState((s) => s.status);
  const lines = useAppState((s) => s.chats[peer] ?? NO_LINES);
  const names = useAppState((s) => s.names);
  const [draft, setDraft] = useState('');
  /** Why the last send or removal failed. */
  const [error, setError] = useState<string>();
  /** What the last file operation did, or why it failed. */
  const [fileResult, setFileResult] = useState<string>();
  const [fileError, setFileError] = useState<string>();
  /** A packet sealed for a file that could not be written; gone with this screen. */
  const held = useRef<HeldPacket | undefined>(undefined);
  /** A file is being opened (picker or read), in this visit or an earlier one: no other file operation starts. */
  const opening = useAppState((s) => s.openingFile);

  const now = useMemo(() => status?.peers.find((p) => p.peer === peer), [status, peer]);
  const name = peerName(names, peer);
  const shown = whileShown(navigation, () => isCurrent(pair));

  const send = shown(() => {
    const text = draft.trim();
    if (!text) return;
    try {
      addOutgoingLine(peer, getNode().send(peer, text), text);
      setDraft('');
      setError(undefined);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  });

  const writeFile = () => {
    const text = draft.trim();
    if (!text || getState().openingFile) return;
    setFileResult(undefined); // Only this write's result shows, or its failure.
    setFileError(undefined);
    try {
      setFileResult(writeLineAsFile(peer, text, name, held));
      setDraft('');
    } catch (e) {
      setFileError(e instanceof Error ? e.message : String(e));
    }
  };

  const openFile = shown(async () => {
    const opened = openDatagram();
    if (!opened) return;
    setFileResult(undefined);
    setFileError(undefined);
    try {
      setFileResult(await opened);
    } catch (e) {
      setFileError(e instanceof Error ? e.message : String(e));
    }
  });

  const remove = shown(() => {
    // The node first: one that is not running gets no command, so nothing is
    // forgotten or removed. Then the settings, saved first: if that throws,
    // nothing is removed.
    let running;
    try {
      running = getNode();
      forgetPeer(peer);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return;
    }
    // The settings no longer name it, whatever the node answers. An answer
    // that failed (Busy) may still be carried out: the pair is taken off the
    // screens all the same, and the command is not repeated; what the node
    // last reported of the other pairs' holders stays until it reports again.
    let erased = false;
    let failed: string | undefined;
    try {
      erased = running.removePair(peer);
    } catch (e) {
      failed = e instanceof Error ? e.message : String(e);
    }
    removePeer(peer, failed === undefined);
    navigation.goBack();
    if (failed !== undefined) Alert.alert('Removal outcome unknown', removalUnknown(name, peer, failed));
    else if (!erased) Alert.alert('Pair removed for now', notErased(name, peer));
  });

  const confirmRemove = shown(() =>
    Alert.alert(
      `Remove the pair with ${name}?`,
      `The pair is erased from this device, with its name and this chat. ${name} keeps its side. Both sides must pair again to talk.${
        // Said also with nothing held now: a message may come while the question is open.
        // And if what an earlier run held may still be stored.
        getState().serving || getState().servingNotRead || getState().services?.holdingFailed
          ? ` Any messages ${name} left here for others are erased too, and are not delivered from here.`
          : ''
      }`,
      [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Remove', style: 'destructive', onPress: remove },
      ],
    ),
  );

  if (!here) {
    return (
      <Screen title="Chat" label="Chat screen">
        <Line muted label="Chat gone">
          This pair was removed. Nothing here acts on it.
        </Line>
      </Screen>
    );
  }

  const footer = (
    <>
      <Field
        label="Message text"
        placeholder="A line to send"
        value={draft}
        onChangeText={(text) => {
          setDraft(text);
          held.current = undefined; // A new draft: a packet held for the old one is not written.
        }}
        onSubmitEditing={send}
        returnKeyType="send"
      />
      <ButtonRow>
        <Button title="Send" label="Send line" onPress={send} disabled={!draft.trim()} />
        {/* Wrapped at the press, not where it is made: it uses a ref (`held`), which React's lint lets no function take during render. */}
        <Button title="Write as file" label="Write line as file" onPress={() => shown(writeFile)()} disabled={!draft.trim() || opening} />
      </ButtonRow>
      {error && <Line>Not done: {error}</Line>}
    </>
  );

  return (
    <Screen title={`Chat with ${name}`} label="Chat screen" footer={footer}>
      <Line muted label="Chat path">
        path now: {pathNow(names, now)}
        {now?.currentAddress ? ` · ${now.currentAddress}` : ''}
        {now?.waiting ? ` · ${now.waiting} waiting` : ''}
      </Line>
      <ButtonRow>
        <Button title="Open file" label="Open datagram file" onPress={() => void openFile()} disabled={opening} />
        <Button title="Remove pair" label="Remove pair" onPress={confirmRemove} />
      </ButtonRow>
      {fileResult && (
        <Line muted label="File result">
          {fileResult}
        </Line>
      )}
      {fileError && <Line label="File error">Not done: {fileError}</Line>}

      <Section title="Lines, in arrival order">
        {lines.length === 0 && <Line muted>No lines yet.</Line>}
        {lines.map((line) => (
          <Line key={line.key}>
            {line.state === 'received' ? '← ' : '→ '}
            {line.text}
            {'  '}[{marker(line)}]
          </Line>
        ))}
      </Section>
    </Screen>
  );
}

/** A packet sealed for a file that could not be written, kept to write again. */
export type HeldPacket = { peer: PeerHandle; text: string; packet: Uint8Array };

/**
 * Seals `text` for `peer` and hands the packet to the share sheet as one
 * file (spec 06, "A file"); returns what to say about it. The line shows as
 * written only once the file is: if writing fails, this throws and nothing
 * is shown, and the draft stays. The packet stays in `held`: writing the
 * same line for the same peer again writes those bytes again instead of
 * sealing the line a second time (spec 06, "Writing": "A write that fails
 * leaves the application holding the bytes, and it may write them again").
 * A sealing that timed out (`Busy`) returned no bytes, but the node may have
 * made and sent the packet anyway (the wrapper's `file_out`): said so, since
 * offering the line again may deliver it twice. Nothing is retried.
 */
export function writeLineAsFile(
  peer: PeerHandle,
  text: string,
  name: string,
  held: { current: HeldPacket | undefined },
): string {
  const kept = held.current;
  const packet = kept && kept.peer === peer && kept.text === text ? kept.packet : seal(peer, text);
  held.current = { peer, text, packet };
  const fileName = shareDatagram(packet);
  held.current = undefined;
  addFileLine(peer, text);
  return `Wrote file ${fileName} (${packet.length} bytes) for ${name}: send it by any means; it opens once.`;
}

/**
 * A `Busy` from `fileIn`: no answer. The node may have read the file after
 * the app gave up, and a file opens once; or it read nothing. Not known,
 * so not said either way.
 */
export const FILE_OUTCOME_UNKNOWN = 'File opening outcome unavailable: the node returned no result. The file may already have opened.';

/**
 * Lets the person pick a file and hands its bytes to the node: resolves to
 * what to say of it, or `undefined` if none was picked; rejects with why
 * not. One file operation at a time, across Chat visits: while one is
 * going (`openingFile`, set before the picker opens, cleared when the pick
 * and handoff end, or when `pickFile` gives up on a read at 30 s, though the
 * native reader may still be busy then and refuse another pick) this returns
 * `undefined` and does nothing. The read goes on once the
 * person has left Chat: the file was theirs to pick, and what opens is
 * delivered (spec 06, "Reading"); only the departed visit's result is not
 * shown.
 */
function openDatagram(): Promise<string | undefined> | undefined {
  if (getState().openingFile) return undefined;
  setOpeningFile(true);
  return (async () => {
    try {
      const content = await pickFile();
      if (!content) return undefined;
      const opened = readFile(content);
      // Spec 06, rule 7: nothing says why a file did not open. A file that
      // opens may carry no line (an acknowledgement); a line it carries shows
      // in the chat of the peer who wrote it, which may not be this one.
      return opened === undefined ? FILE_OUTCOME_UNKNOWN : opened ? 'File opened.' : 'Nothing opened.';
    } finally {
      setOpeningFile(false);
    }
  })();
}

/** Hands a file's bytes to the node: whether it opened, or `undefined` if the node gave no answer (`Busy`). Nothing is retried. */
function readFile(content: Uint8Array): boolean | undefined {
  try {
    return getNode().fileIn(content);
  } catch (e) {
    if ((e instanceof Error ? e.message : String(e)).startsWith('Busy')) return undefined;
    throw e;
  }
}

/** What a `Busy` from `fileOut` adds: no bytes, but perhaps a packet sent. */
export const SEAL_TIMED_OUT = 'No file bytes were returned. The line may already have been sent; offering it again may deliver it twice.';

function seal(peer: PeerHandle, text: string): Uint8Array {
  try {
    return getNode().fileOut(peer, text);
  } catch (e) {
    const why = e instanceof Error ? e.message : String(e);
    if (why.startsWith('Busy')) throw new Error(`${why}. ${SEAL_TIMED_OUT}`);
    throw e;
  }
}

/**
 * What to tell the person when storage could not erase a removed pair. Its
 * name and holder choices are gone: they were saved without it before the
 * removal.
 */
export function notErased(name: string, peer: PeerHandle): string {
  return `Storage could not erase the pair with ${name}. It is gone from this run but may load again after the app restarts, as Peer ${peer} with no name and no holder choices.`;
}

/**
 * What to tell the person when the removal got no answer (`Busy`, or the
 * node stopped): the node may still erase the pair, or keep it.
 */
export function removalUnknown(name: string, peer: PeerHandle, why: string): string {
  return `The node did not answer the removal of the pair with ${name} (${why}); it may still erase the pair, or keep it. Its name and holder choices are forgotten, and the removal is not repeated. If the node keeps the pair, it shows again as Peer ${peer}; its new lines show once a line you send it is answered, or after the app restarts.`;
}

/** The marker shown after a line: its state, and for a received line how it came. */
export function marker(line: ChatLine): string {
  switch (line.state) {
    case 'received':
      // A file is known; the other paths are inferred (gap V1).
      return line.via === 'file' ? 'file' : `${line.via ? viaText(line.via) : 'unknown'}, inferred`;
    case 'file':
      return 'written as file';
    case 'waiting':
      return line.reason ? `waiting: ${line.reason}` : 'waiting';
    case 'unknown':
      // Events were lost, or the node stopped, while it waited (best-effort events).
      return 'outcome unknown';
    case 'sent':
      return 'sent';
    case 'notSent':
      return `not sent: ${line.reason ?? 'no reason given'}`;
  }
}

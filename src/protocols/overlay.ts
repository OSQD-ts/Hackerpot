/**
 * What a deception kit changes about the protocol honeypots while they run.
 *
 * The listeners are built once and never rebuilt on reload (a rebuild would drop live
 * sessions), so a kit activated later cannot be handed to their constructors. Each listener
 * instead reads this overlay through a getter when a connection opens: the banner it greets
 * with, the hostname in its prompt, the message of the day after a login, and the files the
 * fake shell's `cat` and `ls` answer for. A connection keeps what it opened with; the next one
 * sees the newly active kit. Every field is optional, and an absent one leaves the listener's
 * own configured value in place.
 *
 * The SSH identification string is not here: ssh2 fixes it when the server is constructed, so
 * a kit's `[ssh] ident` applies from the next start (src/kits).
 */

/** @experimental */
export interface ProtocolOverlay {
  ssh?: { hostname?: string | undefined; motd?: string | undefined } | undefined;
  ftp?: { banner?: string | undefined } | undefined;
  smtp?: { banner?: string | undefined; hostname?: string | undefined } | undefined;
  telnet?: { banner?: string | undefined; hostname?: string | undefined; motd?: string | undefined } | undefined;
  /** The fake shell SSH and Telnet share: hostname, and file contents by absolute path. */
  shell?: { hostname?: string | undefined; files?: ReadonlyMap<string, string> | undefined } | undefined;
}

/**
 * Reads an overlay getter without letting it fail a connection: a getter that throws is read
 * as no overlay, so the listener answers with its own configuration.
 * @experimental
 */
export function readOverlay(getter: (() => ProtocolOverlay | undefined) | undefined): ProtocolOverlay {
  if (getter === undefined) return {};
  try {
    return getter() ?? {};
  } catch {
    return {};
  }
}

/** Text for a terminal: LF line endings become CRLF, so the display does not stairstep. */
export function terminalText(text: string): string {
  return text.replace(/\r?\n/g, "\r\n");
}

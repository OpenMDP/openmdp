package dev.mdp.platform

import androidx.core.content.FileProvider

/**
 * Gives the share sheet read access to an exported event log or a datagram
 * file, and to nothing else (`res/xml/mdp_log_paths.xml`: `cache/logs` and
 * `cache/datagrams` only).
 * A subclass, so its manifest entry cannot clash with another library's.
 */
class MdpLogFileProvider : FileProvider()

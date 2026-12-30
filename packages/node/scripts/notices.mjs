// The licenses of the Rust crates that are compiled into the library for one
// target, as text. Fails if a crate has no license text. `crate` is the folder
// of the library's crate; the React Native package gives its own.
import { execFileSync } from 'node:child_process'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const cargo = (cwd, ...args) => execFileSync('cargo', args, { cwd, encoding: 'utf8', maxBuffer: 1 << 28 })

// These crates carry no license file; the text is from their repository, at the tag of the version in Cargo.lock.
const ELSEWHERE = [
  [/^napi(-|$)/, 'napi-rs.txt'],
  [/^uniffi(_|$)/, 'uniffi.txt'],
]

export function notices(target, crate = root) {
  const packages = new Map(
    JSON.parse(cargo(crate, 'metadata', '--locked', '--format-version', '1')).packages
      .filter((p) => p.source) // not the crates of this repository
      .map((p) => [`${p.name} v${p.version}`, p]),
  )
  const tree = cargo(crate, 'tree', '--locked', '-e', 'normal', '--target', target, '--prefix', 'none', '--format', '{p}')
  const used = [...new Set(tree.split('\n').map((line) => line.split(' ').slice(0, 2).join(' ')))].sort()

  const texts = new Map() // text -> the crates it is for
  const list = []
  for (const id of used) {
    const p = packages.get(id)
    if (!p) continue
    const dir = dirname(p.manifest_path)
    let files = readdirSync(dir).filter((f) => /^(licen[sc]e|copying|copyright|notice|unlicense)/i.test(f)).map((f) => join(dir, f))
    if (files.length === 0) {
      files = ELSEWHERE.filter(([name]) => name.test(p.name)).map(([, file]) => join(root, 'scripts/licenses', file))
    }
    if (files.length === 0) throw new Error(`${id} has no license text: add it to scripts/licenses`)
    list.push(`${p.name} ${p.version} (${p.license}) https://crates.io/crates/${p.name}/${p.version}`)
    for (const file of files) {
      const text = readFileSync(file, 'utf8').replaceAll('\r\n', '\n').trim()
      texts.set(text, [...(texts.get(text) ?? []), `${p.name} ${p.version}`])
    }
  }
  if (list.length < 50) throw new Error(`only ${list.length} crates found for ${target}`)

  const line = '-'.repeat(78)
  return [
    `Third-party software in this library (${target})`,
    '',
    'The library contains code of the Rust crates below, unchanged. The source of',
    'each, also of those under the Mozilla Public License 2.0, is at its address.',
    'The Rust standard library: see RUST-STANDARD-LIBRARY.html.',
    '',
    ...list,
    ...[...texts].flatMap(([text, crates]) => ['', line, crates.join(', '), line, '', text]),
    '',
  ].join('\n')
}

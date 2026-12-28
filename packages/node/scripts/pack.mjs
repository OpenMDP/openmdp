// Makes the npm packages of a release in dist/, one per system and the main
// one, from the libraries in artifacts/. Publishes nothing.
//   node scripts/pack.mjs [--allow-missing]
import { execFileSync, execSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { notices } from './notices.mjs'

process.chdir(fileURLToPath(new URL('..', import.meta.url)))
const allowMissing = process.argv.includes('--allow-missing') // to try it with fewer systems
const run = (command) => execSync(command, { stdio: ['ignore', 'inherit', 'inherit'] })
const read = (file) => JSON.parse(readFileSync(file, 'utf8'))
const write = (file, value) => writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`)

const LICENSES = ['LICENSE-MIT', 'LICENSE-APACHE']
const SYSTEMS = {
  'x86_64-pc-windows-msvc': 'win32-x64-msvc',
  'x86_64-unknown-linux-gnu': 'linux-x64-gnu',
  'aarch64-unknown-linux-gnu': 'linux-arm64-gnu',
  'aarch64-apple-darwin': 'darwin-arm64',
  'x86_64-apple-darwin': 'darwin-x64',
}
const main = read('package.json')
if (main.private) throw new Error('package.json is marked private')
if (main.napi.targets.join() !== Object.keys(SYSTEMS).join()) throw new Error('napi.targets and SYSTEMS differ')

for (const dir of ['npm', 'dist']) rmSync(dir, { recursive: true, force: true })
mkdirSync('dist')
run('npx --no-install napi create-npm-dirs')

const sysroot = execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8' }).trim()
const packed = []
function pack(dir, expected) {
  const [result] = JSON.parse(execSync(`npm pack ./${dir} --json --pack-destination dist`, { encoding: 'utf8' }))
  const files = result.files.map((f) => f.path).sort()
  if (files.join() !== [...expected, 'README.md', 'package.json'].sort().join()) {
    throw new Error(`${result.name} would hold ${files.join(', ')}`)
  }
  packed.push(result)
}

for (const [target, system] of Object.entries(SYSTEMS)) {
  const library = `openmdp.${system}.node`
  const dir = `npm/${system}`
  if (!existsSync(join('artifacts', library))) {
    if (!allowMissing) throw new Error(`artifacts/${library} is missing`)
    console.log(`left out: ${library}`)
    continue
  }
  cpSync(join('artifacts', library), join(dir, library))
  for (const file of LICENSES) cpSync(file, join(dir, file))
  writeFileSync(join(dir, 'THIRD-PARTY-NOTICES.txt'), notices(target))
  cpSync(join(sysroot, 'share/doc/rust/COPYRIGHT-library.html'), join(dir, 'RUST-STANDARD-LIBRARY.html'))
  const files = [library, ...LICENSES, 'THIRD-PARTY-NOTICES.txt', 'RUST-STANDARD-LIBRARY.html']
  write(join(dir, 'package.json'), { ...read(join(dir, 'package.json')), files })
  pack(dir, files)
}

// The main package names the others. In git it does not: they are not on npm until the release.
const own = ['index.js', 'index.d.ts', ...LICENSES]
mkdirSync('npm/main')
for (const file of [...own, 'README.md']) cpSync(file, join('npm/main', file))
const { scripts, devDependencies, ...published } = main
write('npm/main/package.json', {
  ...published,
  files: own,
  optionalDependencies: Object.fromEntries(Object.values(SYSTEMS).map((s) => [`${main.name}-${s}`, main.version])),
})
pack('npm/main', own)

const sums = packed.map(({ filename }) => `${createHash('sha256').update(readFileSync(join('dist', filename))).digest('hex')}  ${filename}\n`)
writeFileSync('dist/SHA256SUMS', sums.join(''))
for (const p of packed) {
  console.log(`\n${p.name}@${p.version}  ${p.filename}  ${p.size} bytes packed, ${p.unpackedSize} unpacked`)
  for (const f of p.files) console.log(`  ${String(f.size).padStart(9)}  ${f.path}`)
}
console.log(`\n${sums.join('')}`)

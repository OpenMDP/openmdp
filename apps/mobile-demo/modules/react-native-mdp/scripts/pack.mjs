// Makes the npm package in dist/, with the libraries of android/src/main/jniLibs
// and the licenses of what is compiled into them. Publishes nothing.
//   npm run ubrn:android && npm run release
import { execFileSync, execSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { notices } from '../../../../../packages/node/scripts/notices.mjs'

process.chdir(fileURLToPath(new URL('..', import.meta.url)))
const crate = fileURLToPath(new URL('../../../../../ref/mdp-ffi', import.meta.url))
const ABIS = { 'aarch64-linux-android': 'arm64-v8a', 'x86_64-linux-android': 'x86_64' }

const main = JSON.parse(readFileSync('package.json', 'utf8'))
if (main.private) throw new Error('package.json is marked private')
const libraries = Object.values(ABIS).map((abi) => `android/src/main/jniLibs/${abi}/libmdp_ffi.so`)
for (const library of libraries) if (!existsSync(library)) throw new Error(`${library} is missing`)

const NOTICES = 'THIRD-PARTY-NOTICES.txt'
const RUST = 'RUST-STANDARD-LIBRARY.html'
const texts = Object.keys(ABIS).map((target) => notices(target, crate))
writeFileSync(NOTICES, texts.join('\n\n'))
const sysroot = execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8' }).trim()
cpSync(join(sysroot, 'share/doc/rust/COPYRIGHT-library.html'), RUST)

rmSync('dist', { recursive: true, force: true })
mkdirSync('dist')
const [result] = JSON.parse(execSync('npm pack --json --pack-destination dist', { encoding: 'utf8' }))
const files = result.files.map((f) => f.path)
const needed = [...libraries, 'LICENSE-MIT', 'LICENSE-APACHE', NOTICES, RUST, 'README.md', 'src/index.tsx', 'src/generated/mdp_ffi.ts']
const missing = needed.filter((f) => !files.includes(f))
const wrong = files.filter((f) => f.endsWith('.so') && !libraries.includes(f))
if (missing.length || wrong.length) throw new Error(`missing: ${missing}; not allowed: ${wrong}`)
const sum = createHash('sha256').update(readFileSync(join('dist', result.filename))).digest('hex')
writeFileSync('dist/SHA256SUMS', `${sum}  ${result.filename}\n`)
console.log(`${result.name}@${result.version}  ${result.size} bytes packed, ${result.unpackedSize} unpacked`)
for (const f of result.files) console.log(`  ${String(f.size).padStart(9)}  ${f.path}`)

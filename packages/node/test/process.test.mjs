// When the process ends, and what it leaves.
import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { once } from 'node:events'
import { test } from 'node:test'
import { Worker } from 'node:worker_threads'
import { config, exited, scratch, start } from './common.mjs'

const INDEX = new URL('../index.js', import.meta.url).href

/** Runs `script` in a process of its own, with `Node` and `config` there. */
function run(t, config, script) {
  const source = `import { Node } from ${JSON.stringify(INDEX)}\nconst config = ${JSON.stringify(config)}\n${script}`
  const child = spawn(process.execPath, ['--expose-gc', '--input-type=module', '-e', source], { stdio: ['ignore', 'pipe', 'inherit'] })
  child.stdout.setEncoding('utf8')
  t.after(() => child.kill())
  return child
}

test('the process exits by itself after stop', async (t) => {
  const child = run(t, config(scratch(t), 'a'), `
    const node = Node.start(config, (e) => { if (e.type === 'Ready') setTimeout(() => node.stop(), 200) })`)
  assert.equal(await exited(child), 0)
})

test('a failed start does not keep the process alive', async (t) => {
  const child = run(t, { ...config(scratch(t), 'a'), storeDir: 'relative' }, `
    try { Node.start(config, () => {}) } catch (e) { process.exitCode = e.code === 'Config' ? 5 : 6 }`)
  assert.equal(await exited(child), 5)
})

test('a running node keeps the process alive and runs, also when nothing refers to it', async (t) => {
  const settings = config(scratch(t), 'a')
  const child = run(t, settings, `
    Node.start(config, (e) => { if (e.type === 'Ready') console.log('ready') })
    for (let i = 0; i < 5; i++) { gc(); await new Promise((r) => setTimeout(r, 100).unref()) }`)
  await once(child.stdout, 'data')
  await new Promise((resolve) => setTimeout(resolve, 2000))
  assert.equal(child.exitCode, null)
  assert.throws(() => start(t, settings), { code: 'Store' })
  child.kill()
  await exited(child)
  start(t, settings)
})

test('process.exit without stop ends at once', async (t) => {
  const settings = config(scratch(t), 'a')
  const child = run(t, settings, `
    const node = Node.start(config, () => {})
    for (let i = 0; i < 1000; i++) node.send(77n, 'x')
    process.exit(3)`)
  assert.equal(await exited(child), 3)
  start(t, settings)
})

test('a worker that is terminated releases its node', async (t) => {
  const settings = config(scratch(t), 'a')
  const source = `
    const { parentPort, workerData } = require('node:worker_threads')
    import(workerData.index).then(({ Node }) =>
      Node.start(workerData.config, (e) => { if (e.type === 'Ready') parentPort.postMessage('ready') }))`
  const worker = new Worker(source, { eval: true, workerData: { index: INDEX, config: settings } })
  await once(worker, 'message')
  assert.throws(() => start(t, settings), { code: 'Store' })
  await worker.terminate()
  start(t, settings)
})

test('an error thrown by onEvent is an uncaught exception', async (t) => {
  const child = run(t, config(scratch(t), 'a'), `
    process.on('uncaughtException', (e) => { console.log(e.message); node.stop() })
    const node = Node.start(config, (e) => { if (e.type === 'Ready') throw new Error('mine') })`)
  assert.match((await once(child.stdout, 'data'))[0], /^mine/)
  assert.equal(await exited(child), 0)
})

test('the package loads with require', async () => {
  const code = await new Promise((resolve) =>
    execFile(process.execPath, ['-e', `process.exit(typeof require(${JSON.stringify(new URL(INDEX).pathname.replace(/^\/(\w:)/, '$1'))}).Node.start === 'function' ? 0 : 1)`], (e) => resolve(e?.code ?? 0)),
  )
  assert.equal(code, 0)
})

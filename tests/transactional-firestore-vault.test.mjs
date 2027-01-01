// Flow contract: server portals persist and read exact Vault IDs through one Firestore adapter, including inside transactions.
import assert from 'node:assert/strict'
import test from 'node:test'
import { TransactionalFirestoreVaultRepository } from '../dist/transactional-firestore-vault.js'

test('uses Firestore document IDs for direct, query and transactional reads', async () => {
  const calls = []
  const snapshot = { id: 'receipt', exists: true, data: () => ({ id: 'stored-id', converted: 1 }) }
  const documents = { docs: [snapshot] }
  const collection = {
    doc: id => ({ id, get: async () => snapshot }),
    where: (name, op, value) => { calls.push([name, op, value]); return collection },
    get: async () => documents,
  }
  const firestore = {
    collection: () => collection,
    runTransaction: async operation => operation({ get: async ref => ref.id ? snapshot : documents }),
  }
  const vault = new TransactionalFirestoreVaultRepository(firestore)
  const filter = { where: [{ attribute: 'converted', equals: 1 }] }
  async function verifyReadback(port) {
    assert.deepEqual(await port.get('receipts', 'receipt'), { id: 'receipt', converted: 1 })
    assert.deepEqual(await port.query('receipts', filter), [{ id: 'receipt', converted: 1 }])
  }
  await verifyReadback(vault)
  await vault.runTransaction(verifyReadback)
  assert.deepEqual(calls, [['converted', '==', 1], ['converted', '==', 1]])
})

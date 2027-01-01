import type { Firestore, Query } from 'firebase-admin/firestore'
import type { IVaultRepository, VaultQuery, VaultRecord } from 'sos-sdk-core-ts/vault-repository'
import type { TransactionalVaultRepository } from './transactional-vault.js'

/** Server-side Firestore adapter for the shared transactional Vault port. */
export class TransactionalFirestoreVaultRepository implements TransactionalVaultRepository {
  constructor(private readonly firestore: Firestore) {}

  async initialize(): Promise<void> {
    await this.firestore.listCollections()
  }

  private select(collection: string, query: VaultQuery): Query {
    let reference: Query = this.firestore.collection(collection)
    for (const condition of query.where ?? []) {
      reference = condition.equals !== undefined
        ? reference.where(condition.attribute, '==', condition.equals)
        : reference.where(condition.attribute, 'in', condition.in)
    }
    if (query.orderBy) reference = reference.orderBy(query.orderBy.attribute, query.orderBy.direction)
    if (query.offset) reference = reference.offset(query.offset)
    if (query.limit) reference = reference.limit(query.limit)
    return reference
  }

  async runTransaction<T>(operation: (vault: IVaultRepository) => Promise<T>): Promise<T> {
    return this.firestore.runTransaction(transaction => operation({
      get: async <R extends VaultRecord>(collection: string, id: string) => {
        const snapshot = await transaction.get(this.firestore.collection(collection).doc(id))
        return snapshot.exists ? { ...snapshot.data(), id } as R : undefined
      },
      query: async <R extends VaultRecord>(collection: string, query: VaultQuery) => {
        const snapshot = await transaction.get(this.select(collection, query))
        return snapshot.docs.map(document => ({ ...document.data(), id: document.id }) as R)
      },
      put: async (collection, values) => {
        for (const value of Array.isArray(values) ? values : [values]) {
          transaction.set(this.firestore.collection(collection).doc(value.id), value)
        }
        return true
      },
      delete: async (collection, id) => {
        transaction.delete(this.firestore.collection(collection).doc(id))
        return true
      },
    }))
  }

  async put<T extends VaultRecord>(collection: string, values: T | T[]): Promise<boolean> {
    const batch = this.firestore.batch()
    for (const value of Array.isArray(values) ? values : [values]) {
      if (!String(value?.id ?? '').trim()) throw new Error('A vault container requires an id.')
      batch.set(this.firestore.collection(collection).doc(value.id), value)
    }
    await batch.commit()
    return true
  }

  async get<T extends VaultRecord>(collection: string, id: string): Promise<T | undefined> {
    const snapshot = await this.firestore.collection(collection).doc(id).get()
    return snapshot.exists ? { ...snapshot.data(), id } as T : undefined
  }

  async query<T extends VaultRecord>(collection: string, query: VaultQuery): Promise<T[]> {
    const snapshot = await this.select(collection, query).get()
    return snapshot.docs.map(document => ({ ...document.data(), id: document.id }) as T)
  }

  async delete(collection: string, id: string): Promise<boolean> {
    await this.firestore.collection(collection).doc(id).delete()
    return true
  }
}

// Flow contract: only the authenticated Professional Demo backchannel can request the Personal-owned projection for an exact incident.
import assert from 'node:assert/strict'
import test from 'node:test'
import { randomBytes, randomUUID } from 'node:crypto'
import { buildDemoWorkspaceScope } from 'sos-data-utils-ts/demo-workspace-scope'
import { createPortalDemoExchangeHandler } from '../dist/portal-demo-exchange.js'

test('checks the peer credential before resolving the exact card and task', async () => {
  const bearer = randomBytes(32).toString('base64url')
  const scope = buildDemoWorkspaceScope({ deployment: 'test', network: 'demo', portalFamily: 'soschain', tenantId: 'demo-soschain' })
  const subjectIdentifier = `urn:uuid:${randomUUID()}`
  const taskReference = `Task/assistance-${randomBytes(32).toString('hex')}`
  const participant = { actorIdentifier: `urn:uuid:${randomUUID()}` }
  let calls = 0
  const handler = createPortalDemoExchangeHandler({ scope, bearer, emergencyPanelReadProvider: async input => {
    calls++
    assert.deepEqual(input, { scope, subjectIdentifier, taskReference, participant })
    return []
  } })
  const request = authorization => new Request('https://example.test/api/internal/demo/exchange', {
    method: 'POST', headers: { authorization, 'content-type': 'application/json' },
    body: JSON.stringify({ operation: 'readEmergencyPanels', scope, subjectIdentifier, taskReference, participant }),
  })
  assert.equal((await handler(request(''))).status, 401)
  const response = await handler(request(`Bearer ${bearer}`))
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { result: [] })
  assert.equal(calls, 1)
})

test('binds a delegated draft command to the authenticated peer and exact selected subject', async () => {
  const bearer = randomBytes(32).toString('base64url')
  const scope = buildDemoWorkspaceScope({ deployment: 'test', network: 'demo', portalFamily: 'soschain', tenantId: 'demo-soschain' })
  const subjectIdentifier = `urn:uuid:${randomUUID()}`
  const participant = { actorIdentifier: `urn:uuid:${randomUUID()}`, emergencyPanelDraftWrite: true }
  const command = { panelCode: '93165-9' }
  const receipt = { revision: 0, responseId: randomUUID(), answers: {} }
  const handler = createPortalDemoExchangeHandler({ scope, bearer, emergencyPanelDraftProvider: async input => {
    assert.deepEqual(input, { scope, subjectIdentifier, participant, command })
    return receipt
  } })
  const response = await handler(new Request('https://example.test/api/internal/demo/exchange', {
    method: 'POST', headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
    body: JSON.stringify({ operation: 'editEmergencyPanelDraft', scope, subjectIdentifier, participant, command }),
  }))
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { result: receipt })
})

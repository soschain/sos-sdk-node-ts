// Flow contract: registered individual Communication verifies exchange identity and exact operation results. Appointment notices retain their subject and category scope. Wearable commands require registered transport and one matching storage receipt.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { CommunicationCategoryCodes, CommunicationClaim } from 'fhir-data-utils-ts'
import { buildCommunicationParticipantSearchParameters } from 'fhir-data-utils-ts/communication-participant-search'
import { REPOSITORY_SAFE_EXAMPLES as example } from 'sos-data-utils-ts/repository-privacy'
import { INCIDENT_DEVICE_CAPTURE_EXAMPLE } from 'sos-data-utils-ts/gateway-resource-flow-examples'
import { createIndividualCommunicationClient, IndividualCommunicationExchangeError } from '../dist/individual-communication-client.js'

const providerDid = example.subjectCardProviders.humanIndexDid
const actorDid = example.didWeb
const subjectDid = example.subjectCardProviders.animalIndexDid
const clientId = example.resourceUuid
const route = { tenantId: example.tenantId, jurisdiction: 'CA-BC', sector: 'health-care' }
const baseUrl = example.httpsBaseUrl
const bearerToken = 'protected-clinical-token'
const contentType = 'application/x-www-form-urlencoded'

function clientWithResponse(entries, { location = baseUrl, mismatchedThread = false, submitStatus = 202 } = {}) {
  const messages = []
  const calls = []
  const client = createIndividualCommunicationClient({
    baseUrl: location, route, actorDid, providerDid, clientId, bearerToken,
    profile: {
      kind: 'registered',
      adapter: {
        gatewayDid: providerDid,
        async pack(message) { messages.push(message); return 'encrypted-fixture' },
        async unpackVerified() {
          const request = messages.at(-2)
          const result = typeof entries === 'function' ? entries(request.body) : entries
          const body = Array.isArray(result) ? { data: result } : result
          return { iss: providerDid, aud: actorDid, thid: mismatchedThread ? 'another-request' : request.thid, body }
        },
      },
    },
    async fetchImpl(url, init) {
      calls.push({ url: new URL(String(url)), init })
      return calls.length % 2 === 1 ? new Response(null, { status: submitStatus })
        : new Response('response=verified-fixture', { status: 200 })
    },
  })
  return { client, calls, messages }
}

test('reads and publishes only Communication through the canonical secure individual SDK transport', async () => {
  const { client, calls, messages } = clientWithResponse([])
  assert.deepEqual((await client.searchParticipants({ subjectDid })).body, { data: [] })
  const [{ body }, polled] = messages
  assert.deepEqual(body.entry[0].request, { method: 'POST', url: 'Communication/_search' })
  assert.ok(body.entry[0].resource.parameter.some(field => field.name === 'subject' && field.valueString === subjectDid))
  assert.ok(body.entry[0].resource.parameter.some(field => field.name === 'actor' && field.valueString === actorDid))
  assert.equal(polled.thid, messages[0].thid)
  assert.equal(messages[0].iss, actorDid)
  assert.equal(messages[0].aud, providerDid)
  assert.equal(messages[0].client_id, clientId)
  assert.deepEqual(calls.map(({ url, init }) => [
    url.pathname.split('/').slice(-2).join('/'), new Headers(init.headers).get('content-type'),
    new Headers(init.headers).get('authorization'), init.body,
  ]), [
    ['Communication/_search', contentType, `Bearer ${bearerToken}`, 'request=encrypted-fixture'],
    ['Communication/_search-response', contentType, `Bearer ${bearerToken}`, 'request=encrypted-fixture'],
  ])

  const receipt = clientWithResponse([{ response: { status: '201' } }])
  const batch = { resourceType: 'Bundle', type: 'batch', data: [
    { resource: { resourceType: 'Communication', meta: { claims: {} } } },
  ] }
  await receipt.client.publish(batch, example.wearableUuid)
  assert.equal(receipt.messages[0].pthid, example.wearableUuid)
  assert.equal(receipt.calls[0].url.pathname.split('/').slice(-2).join('/'), 'Communication/_batch')
  await assert.rejects(receipt.client.publish({ ...batch, data: [
    { resource: { resourceType: 'Consent', meta: { claims: {} } } },
  ] }), /communication_batch_invalid/u)
  assert.equal(receipt.calls.length, 2)
})

test('links a wearable only after a registered Communication exchange returns its exact successful receipt', async () => {
  const input = { subjectDid, operationId: example.resourceUuid, deviceId: example.wearableUuid, label: 'Pulsómetro' }
  const receipt = { id: input.operationId, response: { status: '200' } }
  const { client, calls, messages } = clientWithResponse([receipt])
  await client.linkIncidentWearable(input)
  const claims = messages[0].body.data[0].resource.meta.claims
  assert.equal(claims[CommunicationClaim.Identifier], input.operationId)
  assert.equal(claims[CommunicationClaim.Subject], subjectDid)
  assert.equal(claims[CommunicationClaim.ContentReference], 'urn:soschain:operation:incident-wearable')
  const text = Buffer.from(claims[CommunicationClaim.ContentAttachmentData], 'base64').toString('utf8')
  assert.deepEqual(JSON.parse(text), { operation: 'link', deviceId: input.deviceId, label: input.label })
  assert.deepEqual(calls.map(({ url }) => url.pathname.split('/').slice(-2).join('/')),
    ['Communication/_batch', 'Communication/_batch-response'])

  for (const reply of [[], [receipt, receipt], [{ ...receipt, id: input.deviceId }],
    [{ ...receipt, response: { status: '201' } }]]) {
    await assert.rejects(clientWithResponse(reply).client.linkIncidentWearable(input), /wearable_link_receipt_invalid/u)
  }
  await assert.rejects(clientWithResponse([receipt], { mismatchedThread: true }).client.linkIncidentWearable(input),
    /response_binding_invalid/u)
  await assert.rejects(clientWithResponse([{ response: { status: '403' } }]).client.linkIncidentWearable(input),
    error => error instanceof IndividualCommunicationExchangeError && error.status === 403 && error.source === 'operation')
  const localClient = createIndividualCommunicationClient({
    baseUrl: 'http://127.0.0.1:3300', route, actorDid, bearerToken, profile: { kind: 'local-plain' },
    async fetchImpl() { assert.fail('No plaintext wearable-link request may be sent') },
  })
  await assert.rejects(localClient.linkIncidentWearable(input), /wearable_link_requires_registered_transport/u)
})

test('starts and stops incident wearable sharing through signed Communication and checks the command receipt', async () => {
  const start = { operation: 'start', deviceId: example.wearableUuid, incidentId: 'synthetic-incident', requestId: example.resourceUuid }
  const stop = { operation: 'stop', deviceId: example.wearableUuid }
  const operationId = example.organizationScopedResources.scheduleUuid
  for (const command of [start, stop]) {
    const input = { subjectDid, operationId, command }
    const receipt = { id: operationId, response: { status: '200' } }
    const { client, calls, messages } = clientWithResponse([receipt])
    await client.setIncidentWearableSharing(input)

    const claims = messages[0].body.data[0].resource.meta.claims
    assert.equal(claims[CommunicationClaim.Subject], subjectDid)
    assert.equal(claims[CommunicationClaim.Identifier], operationId)
    const payload = Buffer.from(claims[CommunicationClaim.ContentAttachmentData], 'base64').toString('utf8')
    assert.deepEqual(JSON.parse(payload), command)
    assert.deepEqual(calls.map(({ url }) => url.pathname.split('/').slice(-2).join('/')),
      ['Communication/_batch', 'Communication/_batch-response'])
    await assert.rejects(clientWithResponse([{ ...receipt, id: example.resourceUuid }]).client.setIncidentWearableSharing(input),
      /wearable_sharing_receipt_invalid/u)
    await assert.rejects(clientWithResponse([{ response: { status: '403' } }]).client.setIncidentWearableSharing(input),
      error => error instanceof IndividualCommunicationExchangeError && error.status === 403 && error.source === 'operation')
  }
})

test('distinguishes an unavailable HTTP search from a denied operation and rejects receipt substitution', async () => {
  await assert.rejects(clientWithResponse([], { submitStatus: 404 }).client.searchParticipants({ subjectDid }),
    error => error instanceof IndividualCommunicationExchangeError && error.status === 404 && error.source === 'http')
  await assert.rejects(clientWithResponse([{ response: { status: '404' } }]).client.searchParticipants({ subjectDid }),
    error => error instanceof IndividualCommunicationExchangeError && error.status === 404 && error.source === 'operation')
  await assert.rejects(clientWithResponse([], { mismatchedThread: true }).client.searchParticipants({ subjectDid }),
    /response_binding_invalid/u)
  assert.throws(() => createIndividualCommunicationClient({
    baseUrl, route, actorDid, bearerToken, profile: { kind: 'local-plain' },
  }), /communication_.*invalid/u)
  assert.throws(() => createIndividualCommunicationClient({
    baseUrl: 'http://127.0.0.1:3300', route, actorDid, bearerToken, profile: { kind: 'registered' },
  }), /communication_.*invalid/u)
})

test('records the exact incident Observation through signed Communication and preserves withdrawal denial', async () => {
  const { deviceId, resource } = INCIDENT_DEVICE_CAPTURE_EXAMPLE
  const input = { subjectDid, operationId: example.resourceUuid, deviceId, resource }
  const receipt = { id: input.operationId, response: { status: '200' } }
  const { client, calls, messages } = clientWithResponse([receipt])
  await client.recordIncidentWearableObservation(input)
  const claims = messages[0].body.data[0].resource.meta.claims
  assert.equal(claims[CommunicationClaim.Subject], subjectDid)
  assert.equal(claims[CommunicationClaim.Identifier], input.operationId)
  const payload = Buffer.from(claims[CommunicationClaim.ContentAttachmentData], 'base64').toString('utf8')
  assert.deepEqual(JSON.parse(payload), { operation: 'record', deviceId, resource })
  assert.deepEqual(calls.map(({ url }) => url.pathname.split('/').slice(-2).join('/')),
    ['Communication/_batch', 'Communication/_batch-response'])
  await assert.rejects(clientWithResponse([]).client.recordIncidentWearableObservation(input), /wearable_record_receipt_invalid/u)
  await assert.rejects(clientWithResponse([{ response: { status: '403' } }]).client.recordIncidentWearableObservation(input),
    error => error instanceof IndividualCommunicationExchangeError && error.status === 403 && error.source === 'operation')
})

test('rejects unsafe route segments before opening the transport', () => {
  for (const changes of [{ tenantId: '..' }, { tenantId: 'clinic/other' }, { sector: '%2fadmin' }, { jurisdiction: 'CA-BC?x=1' }]) {
    assert.throws(() => createIndividualCommunicationClient({
      baseUrl: 'http://127.0.0.1:3300', route: { ...route, ...changes }, actorDid, bearerToken,
      profile: { kind: 'local-plain' },
    }), /registered_gateway_route_invalid/u)
  }
})

test('retains the explicitly configured all-local plaintext profile without using it remotely', async () => {
  const calls = []
  const client = createIndividualCommunicationClient({
    baseUrl: 'http://127.0.0.1:3300', route, actorDid, bearerToken, profile: { kind: 'local-plain' },
    async fetchImpl(url, init) {
      calls.push({ url, init })
      return calls.length === 1 ? new Response(null, { status: 202 }) : Response.json({ body: { data: [] } })
    },
  })
  await client.searchParticipants({ subjectDid, recipientActorId: 'Group/synthetic-care' })
  assert.equal(new Headers(calls[0].init.headers).get('content-type'), 'application/didcomm-plain+json')
  assert.equal(new Headers(calls[1].init.headers).get('content-type'), 'application/json')
  const { parameter } = JSON.parse(calls[0].init.body).body.entry[0].resource
  assert.ok(parameter.some(field => field.name === 'recipient' && field.valueString === 'Group/synthetic-care'))
})

test('delegates research invitations to the already opened controller exchange on the individual Communication batch', async () => {
  const { buildResearchStudyPartyInvitation } = await import('sos-sdk-core-ts/research-study')
  const { ResearchStudyR5PartyRoleSystem } = await import('fhir-data-utils-ts/research-study-r5')
  const { submitIndividualResearchInvitationBatch } = await import('../dist/individual-communication-client.js')
  const resource = buildResearchStudyPartyInvitation({
    researchStudyId: example.resourceUuid, controllerReference: `Organization/${example.tenantId}`,
    communicationId: example.wearableUuid, consentId: example.resourceUuid,
    associatedParty: { role: { coding: [{ system: ResearchStudyR5PartyRoleSystem, code: 'collaborator' }] },
      party: { reference: `PractitionerRole/${example.resourceUuid}` } },
  })
  const body = { resourceType: 'Bundle', type: 'batch', data: [
    { type: 'Communication-v5.0.0', resource, request: { method: 'POST', url: 'Communication' } },
  ] }
  const options = { timeoutMs: 1500 }
  const calls = []
  const result = { poll: { body: { data: [{ id: resource.id, response: { status: '201' } }] } } }
  const opened = { route, async submitAndPoll(...args) { calls.push(args); return result } }
  const operationId = 'research-study-invitations'
  assert.equal(await submitIndividualResearchInvitationBatch(opened, { operationId, body }, options), result)
  assert.deepEqual(calls, [[
    `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/individual/org.hl7.fhir.api/Communication/_batch`,
    `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/individual/org.hl7.fhir.api/Communication/_batch-response`,
    { thid: operationId, body }, options,
  ]])
  const otherResource = { ...resource, resourceType: 'Consent' }
  await assert.rejects(submitIndividualResearchInvitationBatch(opened, {
    operationId, body: { ...body, data: [{ ...body.data[0], resource: otherResource }] },
  }), /research_study_invitation_document_invalid/u)
  assert.equal(calls.length, 1)
})

test('searches the selected subject for appointment notices without requiring the controller to be a named participant', async () => {
  const readback = [{ resource: { resourceType: 'Communication', id: example.resourceUuid } }]
  const { client, calls, messages } = clientWithResponse(readback)

  const verified = await client.searchAppointmentNotifications({ subjectDid })

  assert.deepEqual(verified.body.data, readback)
  assert.deepEqual(messages[0].body, buildCommunicationParticipantSearchParameters({
    subject: subjectDid, page: 1, count: 10, searchParams: { [CommunicationClaim.Category]: [
      CommunicationCategoryCodes.Notification.attributeValue, CommunicationCategoryCodes.Reminder.attributeValue,
    ] },
  }))
  assert.equal(messages[0].iss, actorDid)
  assert.equal(messages[0].aud, providerDid)
  assert.ok(calls[0].url.pathname.endsWith('/individual/org.hl7.fhir.api/Communication/_search'))
  assert.ok(calls[1].url.pathname.endsWith('/individual/org.hl7.fhir.api/Communication/_search-response'))
  await assert.rejects(client.searchAppointmentNotifications({ subjectDid: '*' }), /search_invalid/u)
  assert.equal(calls.length, 2)
})

test('reads every bounded appointment-notice page and rejects a repeated page', async () => {
  const rows = Array.from({ length: 21 }, (_, index) => ({ resource: { resourceType: 'Communication', id: `notice-${index}` } }))
  const pages = [rows.slice(0, 10), rows.slice(10, 20), rows.slice(20)]
  let delivered = 0
  const { client, messages } = clientWithResponse(() => pages[delivered++])
  assert.deepEqual((await client.searchAppointmentNotifications({ subjectDid })).body.data, rows)
  assert.equal(messages.length, 6)
  const repeated = clientWithResponse(pages[0])
  await assert.rejects(repeated.client.searchAppointmentNotifications({ subjectDid }), /search_repeated_page/u)
  assert.equal(repeated.calls.length, 4)
  const repeatedWithTotal = clientWithResponse({ data: pages[0], total: 20 })
  await assert.rejects(repeatedWithTotal.client.searchAppointmentNotifications({ subjectDid }), /search_repeated_page/u)
  assert.equal(repeatedWithTotal.calls.length, 4)
})

test('delegates a claims-first individual Communication batch to the opened controller without changing its thread', async () => {
  const { submitOpenedIndividualCommunicationBatch } = await import('../dist/individual-communication-client.js')
  const resource = { resourceType: 'Communication', id: example.resourceUuid, meta: { claims: {
    'Communication.identifier': `urn:uuid:${example.resourceUuid}`, 'Communication.status': 'completed',
  } } }
  const body = { resourceType: 'Bundle', type: 'batch', data: [
    { type: 'Communication-v5.0.0', resource, request: { method: 'POST', url: 'Communication' } },
  ] }
  const calls = []
  const result = { poll: { status: 200, body: { data: [{ id: resource.id, response: { status: '201' } }] } } }
  const opened = { route, async submitAndPoll(...args) { calls.push(args); return result } }
  assert.equal(await submitOpenedIndividualCommunicationBatch(opened, { operationId: example.wearableUuid, body }), result)
  assert.deepEqual(calls[0].map((part, index) => index < 2 ? part.split('/').slice(-3).join('/') : part), [
    'org.hl7.fhir.api/Communication/_batch', 'org.hl7.fhir.api/Communication/_batch-response',
    { thid: example.wearableUuid, body }, undefined,
  ])
  await assert.rejects(submitOpenedIndividualCommunicationBatch(opened, {
    operationId: example.wearableUuid, body: { ...body, data: [{ ...body.data[0], request: { method: 'POST', url: 'Observation' } }] },
  }), /individual_communication_batch_invalid/u)
  assert.equal(calls.length, 1)
})

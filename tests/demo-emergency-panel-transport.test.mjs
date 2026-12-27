// Flow contract: the Demo SDK sends the shared Communication command to the configured Gateway and accepts only the matching coded receipt.
import assert from 'node:assert/strict'
import test from 'node:test'
import { randomBytes, randomUUID } from 'node:crypto'
import { CommunicationClaim, ConditionClaim, FhirCodeSystems } from 'fhir-data-utils-ts'
import { emergencyPanelDraftCategory } from "sos-sdk-core-ts/emergency-panel-request"
import { emergencyActiveDiagnosesPanel, emergencySupportPanels, encodeEmergencyDiagnosisSelection } from 'sos-data-utils-ts/emergency-questionnaire'
import { createDemoGatewayEmergencyPanelTransport } from '../dist/registered-emergency-panel-transport.js'

test('submits a scoped draft read and rejects malformed or foreign write receipts', async () => {
  const token = randomBytes(32).toString('base64url')
  const sender = `urn:uuid:${randomUUID()}`
  const scopeKey = 'test/demo/soschain/demo-soschain'
  const generationId = randomUUID()
  const expiresAt = Date.now() + 60_000
  const baseUrl = 'http://127.0.0.1:3010'
  const subject = `urn:uuid:${randomUUID()}`
  const panelCode = emergencySupportPanels[0].code
  const resource = { id: randomUUID(), resourceType: 'QuestionnaireResponse', meta: { claims: {} } }
  let revision = 0
  const send = createDemoGatewayEmergencyPanelTransport({ baseUrl, token, sender, scopeKey, generationId, expiresAt,
    fetchImpl: async (url, request) => {
      assert.equal(url.href, `${baseUrl}/api/internal/demo/emergency-panels`)
      assert.equal(request.redirect, 'error')
      assert.equal(request.headers.authorization, `Bearer ${token}`)
      const sent = JSON.parse(request.body)
      assert.equal(sent.scopeKey, scopeKey)
      assert.equal(sent.generationId, generationId)
      assert.equal(sent.expiresAt, expiresAt)
      assert.equal(sent.communication.data[0].resource.meta.claims[CommunicationClaim.Subject], subject)
      return Response.json({ revision, resource })
    },
  })
  await assert.deepEqual(await send({ subject, panelCode, operation: { kind: 'read' } }), { revision: 0, resource })
  revision = 1
  await assert.rejects(send({ subject, panelCode, operation: { kind: 'write', revision: 0, resource } }), /emergency_panel_response_subject_invalid/u)
})

test('a professional read explicitly carries the verified assignment and an unshared panel returns empty', async () => {
  const subject = `urn:uuid:${randomUUID()}`
  const assignment = { id: randomUUID(), audience: { organizationDid: 'did:web:example.test', jurisdiction: 'CA-BC', role: 'paramedic' } }
  const send = createDemoGatewayEmergencyPanelTransport({
    baseUrl: 'http://127.0.0.1:3010', token: randomBytes(32).toString('base64url'), sender: `urn:uuid:${randomUUID()}`,
    scopeKey: 'test/demo/soschain/demo-soschain', generationId: randomUUID(), expiresAt: Date.now() + 60_000,
    fetchImpl: async (_url, request) => {
      const input = JSON.parse(request.body)
      assert.deepEqual(input.assignment, assignment)
      assert.equal(input.communication.data[0].resource.meta.claims[CommunicationClaim.Subject], subject)
      return Response.json(null)
    },
  })
  assert.equal(await send.readShared({ subject, panelCode: emergencySupportPanels[0].code, assignment }), undefined)
})

test('a delegated draft read identifies the exact editor and sends the common draft category', async () => {
  const sender = `urn:uuid:${randomUUID()}`
  const subject = `urn:uuid:${randomUUID()}`
  const editorDid = `did:web:example.test:employee:${sender.slice('urn:uuid:'.length)}`
  const resource = { id: randomUUID(), resourceType: 'QuestionnaireResponse', meta: { claims: {} } }
  const send = createDemoGatewayEmergencyPanelTransport({
    baseUrl: 'http://127.0.0.1:3010', token: randomBytes(32).toString('base64url'), sender,
    scopeKey: 'test/demo/soschain/demo-soschain', generationId: randomUUID(), expiresAt: Date.now() + 60_000,
    fetchImpl: async (_url, request) => {
      const input = JSON.parse(request.body)
      assert.equal(input.editorDid, editorDid)
      assert.equal(input.assignment, undefined)
      assert.equal(input.communication.data[0].resource.meta.claims[CommunicationClaim.Category], emergencyPanelDraftCategory)
      return Response.json({ revision: 0, resource })
    },
  })
  assert.deepEqual(await send.editDraft({ subject, panelCode: emergencySupportPanels[0].code,
    operation: { kind: 'read' }, editorDid }), { revision: 0, resource })
})

test('binds approved diagnosis disclosure to the exact projected evidence', async () => {
  const subject = `urn:uuid:${randomUUID()}`
  const id = randomBytes(32).toString('hex')
  const reference = `Condition/${id}`
  const code = `${FhirCodeSystems.SnomedCt}|35919005`
  const diagnosisEvidence = [{reference, code}]
  const claims = Object.fromEntries(Object.entries(encodeEmergencyDiagnosisSelection(subject,[reference]))
    .filter(([,value])=>value!==undefined).map(([key,value])=>[key,[value]]))
  const resource = {id:randomUUID(),resourceType:'QuestionnaireResponse',meta:{claims}}
  const condition = {id,resourceType:'Condition',meta:{claims:{[ConditionClaim.Code]:[code]}}}
  const assignment = {id:randomUUID(),audience:{organizationDid:'did:web:example.test',jurisdiction:'CA-BC',role:'paramedic'}}
  let projected = condition
  const send = createDemoGatewayEmergencyPanelTransport({
    baseUrl:'http://127.0.0.1:3010',token:randomBytes(32).toString('base64url'),sender:`urn:uuid:${randomUUID()}`,
    scopeKey:'test/demo/soschain/demo-soschain',generationId:randomUUID(),expiresAt:Date.now()+60_000,diagnosisEvidence,
    fetchImpl:async (_url,request)=>{
      assert.deepEqual(JSON.parse(request.body).diagnosisEvidence,diagnosisEvidence)
      return Response.json({revision:1,resource,diagnoses:[projected]})
    },
  })
  const read = () => send.readShared({subject,panelCode:emergencyActiveDiagnosesPanel.code,assignment})
  assert.deepEqual(await read(),{revision:1,resource,diagnoses:diagnosisEvidence})
  projected = {...condition, meta:{claims:{[ConditionClaim.Code]:[`${FhirCodeSystems.SnomedCt}|52448006`]}}}
  await assert.rejects(read(),/emergency_panel_diagnosis_receipt_invalid/u)
})

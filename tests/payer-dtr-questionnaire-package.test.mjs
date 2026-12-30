// Flow contract: a current clinician grant sends the approved R4 order, coverage and CRD context to the enrolled payer. Only matching questionnaire packages return to the trusted server. A withdrawn grant or an unrelated result yields no package and leaves clinical care independent.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import * as sdk from '../dist/index.js'

const profile = 'http://hl7.org/fhir/us/davinci-dtr/StructureDefinition/'
const ref = reference => ({reference})
const order = {resourceType: 'ServiceRequest', id: 'oxygen', status: 'active', intent: 'order',
  subject: ref('Patient/member'), encounter: ref('Encounter/visit')}
const coverage = {resourceType: 'Coverage', id: 'policy', status: 'active',
  beneficiary: ref('Patient/member'), payor: [ref('Organization/payer')]}
const selection = {patientId: 'member', encounterId: 'visit', orderId: 'oxygen', coverageId: 'policy',
  assertionId: 'opaque-crd-context'}

function questionnairePackage(id) {
  const url = 'https://payer.example.test/forms/' + id
  return {resourceType: 'Bundle', type: 'collection', entry: [
    {resource: {resourceType: 'Questionnaire', url, version: '2.0', status: 'active',
      item: [{linkId: 'referral', type: 'boolean', text: 'Is there a referral?'}]}},
    {resource: {resourceType: 'QuestionnaireResponse', status: 'in-progress', questionnaire: url + '|2.0',
      subject: ref('Patient/member'), extension: [
        {url: profile + 'qr-context', valueReference: ref('ServiceRequest/oxygen')},
        {url: profile + 'qr-coverage', valueReference: ref('Coverage/policy')},
        {url: profile + 'intendedUse', valueCodeableConcept: {coding: [{
          system: 'http://hl7.org/fhir/us/davinci-crd/CodeSystem/coverage-information-codes', code: 'withorder',
        }]}},
      ]}},
    {resource: {resourceType: 'ValueSet', url: url + '/codes', version: '2.0', status: 'active'}},
  ]}
}

test('POSTs a DTR package request and returns the complete matched server-side packages', async t => {
  let active = true
  let mode = 'valid'
  const requests = []
  const packages = [questionnairePackage('oxygen'), questionnairePackage('assessment')]
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    requests.push({path: req.url, method: req.method, authorization: req.headers.authorization,
      mediaType: req.headers['content-type'], body: JSON.parse(Buffer.concat(chunks))})
    if (mode === 'outage') return res.writeHead(503).end()
    if (mode === 'redirect') return res.writeHead(307, {location: '/elsewhere'}).end()
    if (mode === 'revoked') active = false
    const selected = structuredClone(packages)
    const response = selected[1].entry[1].resource
    if (mode === 'patient') response.subject = ref('Patient/other')
    if (mode === 'coverage') response.extension[1].valueReference = ref('Coverage/other')
    if (mode === 'order') response.extension[0].valueReference = ref('ServiceRequest/other')
    if (mode === 'canonical') response.questionnaire = response.questionnaire.replace('|2.0', '|1.0')
    if (mode === 'final') response.status = 'completed'
    if (mode === 'duplicate') selected.push(selected[0])
    if (mode === 'empty') selected.length = 0
    if (mode === 'ambiguous') selected[1].entry.push({resource: response})
    if (mode === 'unsafe-entry') selected[1].entry[0].request = {method: 'POST', url: 'Questionnaire'}
    const parameter = selected.map(resource => ({name: 'packagebundle', resource}))
    if (mode === 'error-outcome') parameter.push({name: 'outcome', resource: {
      resourceType: 'OperationOutcome', issue: [{severity: 'error', code: 'invalid'}],
    }})
    res.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({resourceType: 'Parameters', parameter}))
  }).listen(0, '127.0.0.1')
  t.after(() => {server.closeAllConnections(); server.close()})
  await once(server, 'listening')
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/fhir'
  const options = {baseUrl, fhirBase: 'https://ehr.example.test/fhir', insurerReference: 'Organization/payer'}
  assert.throws(() => sdk.createPayerDtrQuestionnairePackageClient(options), /https/i)
  const client = sdk.createPayerDtrQuestionnairePackageClient({...options, allowLoopbackHttp: true})
  const command = {order, coverage, selection, bearerToken: 'synthetic-dtr-token', isCurrent: async () => active}
  await assert.rejects(client.retrieve({...command, order: {...order, encounter: ref('Encounter/other')}}), /authorized DTR/i)
  await assert.rejects(client.retrieve({...command, coverage: {...coverage, payor: [ref('Organization/other')]}}), /authorized DTR/i)
  active = false
  assert.deepEqual(await client.retrieve(command), {status: 'unavailable'})
  assert.equal(requests.length, 0)
  active = true
  assert.deepEqual(await client.retrieve(command), {status: 'matched', packages})
  assert.deepEqual(requests[0], {path: '/fhir/Questionnaire/$questionnaire-package', method: 'POST',
    authorization: 'Bearer synthetic-dtr-token', mediaType: 'application/fhir+json', body: {
      resourceType: 'Parameters', parameter: [{name: 'coverage', resource: coverage},
        {name: 'order', resource: order}, {name: 'context', valueString: selection.assertionId}],
    }})
  for (mode of ['patient', 'coverage', 'order', 'canonical', 'final', 'duplicate', 'empty', 'ambiguous',
    'unsafe-entry', 'error-outcome', 'outage', 'redirect', 'revoked']) {
    assert.deepEqual(await client.retrieve(command), {status: 'unavailable'}, mode)
  }
  assert.ok(requests.every(request => request.path === '/fhir/Questionnaire/$questionnaire-package'))
})

// Flow contract: an authorized billing worker reads the exact payer decision version and exposes only the matching signed invoice allocation. The payer decision never constitutes a payment or a receipt. Revocation, payer outage and inconsistent amounts make the settlement binding unavailable.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import * as sdk from '../dist/index.js'

const contentId = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const expected = {claim: 'Claim/encounter-synthetic', patient: 'Patient/insured-synthetic', insurer: 'Organization/payer'}
const invoice = {
  owner: {tenantId: 'personal-synthetic', organizationReference: 'owner-synthetic'},
  invoiceReference: 'clinic-invoice-synthetic', invoiceVersion: contentId('signed manifest'),
  pdfArtifactId: contentId('invoice pdf'), clinicReference: 'clinic-synthetic', insurerReference: 'insurer-synthetic',
  currency: 'USD', invoiceTotalMinor: 30010, mode: 'owner-reimbursement',
}

test('binds the payer adjudication to the exact signed invoice and the approved payment mode', async t => {
  const requested = []
  let active = true
  let condition = 'ready'
  let [ownerMinor, insurerMinor] = [6007, 24003]
  const server = createServer((request, reply) => {
    requested.push([request.url, request.headers.authorization])
    if (condition === 'offline') return reply.writeHead(503).end()
    if (condition === 'revoked') active = false
    const coding = code => ({coding: [{system: 'https://payer.example.test/totals', code}]})
    return reply.writeHead(200, {'content-type': 'application/fhir+json'}).end(JSON.stringify({
      resourceType: 'ClaimResponse', id: 'final', meta: {versionId: condition === 'updated' ? '3' : '2'},
      status: 'active', use: condition === 'prior-authorization' ? 'preauthorization' : 'claim', outcome: 'complete',
      patient: {reference: expected.patient}, insurer: {reference: expected.insurer}, request: {reference: expected.claim},
      total: [
        {category: coding('owner'), amount: {value: ownerMinor / 100, currency: 'USD'}},
        {category: coding('insurer'), amount: {value: insurerMinor / 100, currency: condition === 'currency' ? 'CAD' : 'USD'}},
      ],
    }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); server.close()})
  const options = {
    baseUrl: 'http://127.0.0.1:' + server.address().port + '/fhir', insurerReference: expected.insurer, payerOrganizationReference: invoice.insurerReference, allowLoopbackHttp: true,
    projectAdjudication(_, response) {
      const [owner, insurer] = response.total.map(row => row.amount)
      return {
        currency: insurer.currency, patientResponsibilityMinor: Math.round(owner.value * 100),
        insurerResponsibilityMinor: Math.round(insurer.value * 100),
      }
    },
  }
  const client = sdk.createPayerClaimAdjudicationClient(options)
  const decision = {
    adjudicationReference: 'synthetic-payer-decision-2', responseId: 'final', versionId: '2',
    expected, bearerToken: 'adjudication-synthetic-token', isCurrent: async () => active,
    invoiceBinding: {...invoice, owner: {...invoice.owner}},
  }
  const resolve = (selected = invoice, selection = decision) => sdk.readPayerInvoiceSettlement(client, selected, selection)
  const adjudicationReference = decision.adjudicationReference
  assert.deepEqual(await resolve(), {...invoice, adjudicationReference,
    ownerResponsibilityMinor: 6007, insurerResponsibilityMinor: 24003})
  assert.deepEqual(requested[0], ['/fhir/ClaimResponse/final/_history/2', 'Bearer adjudication-synthetic-token'])
  assert.deepEqual(await resolve({...invoice, mode: 'direct-payment'}), {...invoice, mode: 'direct-payment',
    adjudicationReference, ownerResponsibilityMinor: 6007, insurerResponsibilityMinor: 24003})
  const beforeRejected = requested.length
  const unmapped = sdk.createPayerClaimAdjudicationClient({...options, payerOrganizationReference: undefined})
  assert.equal(await sdk.readPayerInvoiceSettlement(unmapped, invoice, decision), undefined)
  const otherPayer = {...invoice, insurerReference: 'insurer-unrelated'}
  assert.equal(await resolve(otherPayer, {...decision, invoiceBinding: otherPayer}), undefined)
  for (const different of [
    {...invoice, invoiceReference: 'another-invoice-same-total'},
    {...invoice, invoiceVersion: contentId('another exact version')},
    {...invoice, pdfArtifactId: contentId('another exact PDF')},
    {...invoice, clinicReference: 'another-clinic'},
    {...invoice, owner: {...invoice.owner, tenantId: 'another-index'}},
    {...invoice, owner: {...invoice.owner, organizationReference: 'another-owner'}},
  ]) {
    assert.equal(await resolve(different), undefined)
  }
  assert.equal(await resolve(invoice, {...decision, invoiceBinding: undefined}), undefined)
  assert.equal(requested.length, beforeRejected)
  condition = 'prior-authorization'
  assert.equal(await resolve(), undefined)
  condition = 'ready'

  for ([ownerMinor, insurerMinor] of [[30010, 0], [0, 30010]]) {
    const binding = await resolve()
    assert.equal(binding.ownerResponsibilityMinor, ownerMinor)
    assert.equal(binding.insurerResponsibilityMinor, insurerMinor)
  }
  ownerMinor = 1
  assert.equal(await resolve(), undefined)
  ownerMinor = 0
  for (condition of ['currency', 'offline', 'updated', 'revoked']) assert.equal(await resolve(), undefined, condition)
  const count = requested.length
  await assert.rejects(resolve(invoice, {...decision, versionId: undefined}), /version/i)
  await assert.rejects(resolve({...invoice, pdfArtifactId: 'unverified'}), /contentId/i)
  assert.equal(requested.length, count)
})

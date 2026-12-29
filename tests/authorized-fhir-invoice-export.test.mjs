// Flow contract: export only a current portal selection whose exact signed PDF can be recovered under the same session and manifest. The R4 or R5 collection is a derived, unsigned view. A different version or PDF, a cross-site request or a withdrawn selection returns no claims.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import {DocumentReferenceClaim as D, InvoiceClaim as I} from 'fhir-data-utils-ts/claims'
import * as sdk from '../dist/index.js'

const origin = 'https://portal.example'
const reference = 'invoice:clinic-31'
const bytes = Buffer.from('%PDF-1.4\nClinic invoice\n%%EOF')
const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const manifest = hash('signed clinic manifest')
const selection = {
  invoiceReference: reference, manifestVersion: manifest, pdfArtifactId: hash(bytes),
  invoice: {id: 'clinic-31', claims: {[I.Status]: 'issued', [I.Issuer]: 'Organization/clinic',
    [I.TotalGrossValue]: '100.00', [I.TotalGrossCurrency]: 'USD'}},
  documentId: 'signed-clinic-pdf', provenanceId: 'invoice-export-31', recorded: '2026-12-29T09:00:00Z',
}
const attachment = origin + '/api/invoices/pdf?invoice=' + encodeURIComponent(reference) + '&version=' + manifest

function request({version = manifest, fhirVersion = '4.0', site = 'same-origin', extra = '', cookie = 'sid=active'} = {}) {
  return new Request(origin + '/api/invoices/fhir?invoice=' + encodeURIComponent(reference) +
    '&version=' + version + '&fhirVersion=' + fhirVersion + extra,
  {headers: {'sec-fetch-site': site, ...(cookie ? {cookie} : {})}})
}

function fixture() {
  let mode = 'active'
  let reads = 0
  const projected = []
  const route = sdk.createAuthorizedFhirInvoiceExport({
    portalOrigin: origin, pdfPath: '/api/invoices/pdf', exporterReference: 'Organization/exporter',
    async resolveInvoice(cookie, invoiceReference, version) {
      assert.equal(cookie, 'sid=active')
      assert.equal(invoiceReference, reference)
      if (mode === 'revoked') return
      return version === manifest && mode === 'foreign' ? {...selection, invoiceReference: 'invoice:other'} : selection
    },
    async readVerifiedPdf(request) {
      reads++
      assert.equal(request.url, attachment)
      assert.equal(request.headers.get('cookie'), 'sid=active')
      assert.equal(request.headers.get('sec-fetch-site'), 'same-origin')
      if (mode === 'withdrawn-during-read') mode = 'revoked'
      if (mode === 'gateway-denied') return new Response(null, {status: 404})
      return new Response(mode === 'changed-pdf' ? '%PDF-replacement' : bytes, {headers: {'content-type': 'application/pdf'}})
    },
    buildCollection(input, version) {
      projected.push({input, version})
      return {resourceType: 'Bundle', type: 'collection', ...(mode === 'signed-projection' ? {signature: {data: 'bad'}} : {}),
        entry: [
          {resource: {resourceType: 'Invoice', id: input.invoice.id}},
          {resource: {resourceType: 'DocumentReference', id: input.document.id}},
          {resource: {resourceType: 'Provenance', id: input.provenanceId}},
        ]}
    },
  })
  return {route, projected, reads: () => reads, setMode(value) {mode = value}}
}

test('passes authoritative claims and the exact original link to the owning FHIR builder', async () => {
  const {route, projected, reads} = fixture()
  for (const [fhirVersion, builderVersion] of [['4.0', '4.0.1'], ['5.0', '5.0']]) {
    const result = await route(request({fhirVersion}))
    assert.equal(result.status, 200)
    assert.equal(result.headers.get('content-type'), 'application/fhir+json; fhirVersion=' + fhirVersion)
    assert.equal(result.headers.get('cache-control'), 'private, no-store')
    const bundle = await result.json()
    assert.equal(bundle.signature, undefined)
    assert.equal(bundle.type, 'collection')
    const {input, version} = projected.at(-1)
    assert.equal(version, builderVersion)
    assert.deepEqual(input.invoice, selection.invoice)
    assert.equal(input.fhirBaseUrl, origin + '/fhir/' + fhirVersion)
    assert.equal(input.document.claims[D.Location], attachment)
    assert.equal(input.document.claims[D.ContentType], 'application/pdf')
    assert.ok(input.document.claims[D.Identifier].endsWith('|' + selection.pdfArtifactId))
    assert.deepEqual(input.projection, {recorded: selection.recorded, agent: 'Organization/exporter'})
  }
  assert.equal(reads(), 2)
})

test('withholds FHIR claims when request, verified PDF or current selection cannot be confirmed', async () => {
  const {route, projected, reads, setMode} = fixture()
  for (const [options, status] of [
    [{site: 'same-site'}, 403], [{cookie: ''}, 401], [{fhirVersion: '4.3'}, 400],
    [{version: 'invalid'}, 400], [{extra: '&version=' + manifest}, 400], [{extra: '&tenant=other'}, 400],
    [{version: hash('another version')}, 404],
  ]) assert.equal((await route(request(options))).status, status)
  setMode('foreign')
  assert.equal((await route(request())).status, 404)
  assert.equal(reads(), 0)
  for (const mode of ['gateway-denied', 'changed-pdf', 'withdrawn-during-read']) {
    setMode(mode)
    const response = await route(request())
    assert.equal(response.status, 404)
    assert.doesNotMatch(await response.text(), /clinic-31|Bundle|Invoice\./u)
  }
  assert.equal(projected.length, 0)
  setMode('signed-projection')
  assert.equal((await route(request())).status, 502)
})

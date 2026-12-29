// Flow contract: the holder and disclosed professional can read the same exact, versioned invoice under independent portal sessions. FHIR export pins the complete authorized selection and the authority's clinic identity mapping across original readback. A scope change with identical PDF bytes still prevents export.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {DocumentReferenceClaim, InvoiceClaim} from 'fhir-data-utils-ts/claims'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import * as sdk from '../dist/index.js'

const pdf = Buffer.from('%PDF-1.4\nClinic invoice\n%%EOF')
const hash = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const manifestVersion = hash('manifest')
const issuerReference = 'Organization/clinic'
const invoiceReference = 'clinic-invoice-42'
const pdfArtifactId = hash(pdf)
const projection = {invoice: {id: 'clinic-invoice-42', claims: {[InvoiceClaim.Issuer]: issuerReference}},
  documentId: 'original-pdf', provenanceId: 'derived-invoice', recorded: '2026-12-29T11:00:00Z'}
const holder = {kind: 'indexed', invoiceReference, manifestVersion, issuerReference, artifactId: pdfArtifactId, gatewayAccessToken: 'holder-token'}
const clinic = {kind: 'disclosed', invoiceReference, manifestVersion, grant: {id: 'clinic-invoice-grant', artifactId: pdfArtifactId},
  gatewayAccessToken: 'professional-token'}
const pdfPath = '/api/invoices/pdf'
const baseQuery = 'invoice=' + invoiceReference + '&version=' + manifestVersion

function fixture(origin, initial, condition = 'stable', issuer = issuerReference, projected = projection) {
  let calls = 0
  const gatewayReads = []
  const documents = sdk.createAuthorizedPortalInvoiceDocuments({
    portalOrigin: origin, pdfPath, exporterReference: 'Organization/exporter',
    async resolveDocument(cookie, reference, version) {
      calls++
      if (cookie !== 'session=current' || reference !== invoiceReference || version !== manifestVersion) return undefined
      if (condition === 'revoked' && calls > 1) return undefined
      const active = condition === 'switched-scope' && calls > 1 ? {...initial, gatewayAccessToken: 'new-scope-token'} : initial
      return {issuerReference: issuer, pdf: active, projection: condition === 'pdf-only' ? undefined : projected}
    },
    createPdfRoute({resolveSelection}) {
      return async request => {
        const url = new URL(request.url)
        const args = [request.headers.get('cookie'), url.searchParams.get('invoice'), url.searchParams.get('version')]
        const first = await resolveSelection(...args)
        if (!first) return new Response(null, {status: 404})
        gatewayReads.push(first)
        if (!await resolveSelection(...args)) return new Response(null, {status: 404})
        return new Response(pdf, {headers: {'content-type': 'application/pdf'}})
      }
    },
    buildCollection(input) {
      assert.equal(input.document.claims[DocumentReferenceClaim.Location], origin + pdfPath + '?' + baseQuery)
      assert.equal(input.invoice.claims[InvoiceClaim.Issuer], projected.invoice.claims[InvoiceClaim.Issuer])
      return {resourceType: 'Bundle', type: 'collection', entry: [
        {resource: {resourceType: 'Invoice'}}, {resource: {resourceType: 'DocumentReference'}},
        {resource: {resourceType: 'Provenance'}},
      ]}
    },
  })
  const request = (path, query = baseQuery) => new Request(origin + path + '?' + query, {
    headers: {'sec-fetch-site': 'same-origin', cookie: 'session=current'},
  })
  return {pdf: query => documents.pdf(request(pdfPath, query)),
    fhir: release => documents.fhir(request('/api/invoices/fhir', baseQuery + '&fhirVersion=' + release)), gatewayReads}
}

test('pins the version, private PDF and unsigned export for both index and disclosure access', async () => {
  for (const [origin, selection] of [['https://personal.example.invalid', holder], ['https://professional.example.invalid', clinic]]) {
    const access = fixture(origin, selection)
    const downloaded = await access.pdf()
    assert.equal(downloaded.status, 200)
    assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), pdf)
    for (const release of ['4.0', '5.0']) {
      const exported = await access.fhir(release)
      assert.equal(exported.status, 200)
      assert.equal((await exported.json()).signature, undefined)
    }
    assert.equal(access.gatewayReads.length, 3)
    assert.ok(access.gatewayReads.every(read => read.gatewayAccessToken === selection.gatewayAccessToken))
  }
})

test('projects the clinical issuer only through the authority mapping for the verified commercial issuer', async () => {
  const origin = 'https://personal.example.invalid'
  const commercialIssuer = 'did:web:clinic.example.invalid'
  const current = {...holder, issuerReference: commercialIssuer}
  const mapped = {...projection, fhirIssuerReference: issuerReference}
  const documents = fixture(origin, current, 'stable', commercialIssuer, mapped)
  assert.equal((await documents.pdf()).status, 200)
  assert.equal((await documents.fhir('5.0')).status, 200)
  for (const selection of [projection, {...mapped, fhirIssuerReference: 'Organization/unrelated-clinic'}]) {
    const denied = fixture(origin, current, 'stable', commercialIssuer, selection)
    assert.equal((await denied.fhir('5.0')).status, 404)
    assert.equal(denied.gatewayReads.length, 0)
    assert.equal((await denied.pdf()).status, 200)
  }
})

test('denies versionless requests, changed authority and mismatched access records', async () => {
  const origin = 'https://personal.example.invalid'
  const versionless = fixture(origin, holder)
  assert.equal((await versionless.pdf('invoice=' + invoiceReference)).status, 400)
  assert.equal(versionless.gatewayReads.length, 0)
  for (const condition of ['switched-scope', 'revoked']) {
    const changed = fixture(origin, holder, condition)
    assert.equal((await changed.fhir('5.0')).status, 404)
    assert.equal(changed.gatewayReads.length, 0)
  }
  const foreign = fixture(origin, {...holder, issuerReference: 'Organization/unrelated'})
  assert.equal((await foreign.pdf()).status, 404)
  assert.equal(foreign.gatewayReads.length, 0)
})

test('the verified original stays available when an authorized FHIR projection is missing', async () => {
  const access = fixture('https://personal.example.invalid', holder, 'pdf-only')
  assert.equal((await access.pdf()).status, 200)
  assert.equal((await access.fhir('4.0')).status, 404)
})

test('requires a deployment-owned authority for the correct portal access kind', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'clinic-invoice-read-authority-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const authority = join(directory, 'authority.cjs')
  await writeFile(authority, "exports.accessKind = 'indexed'\nexports.resolveDocument = async () => undefined\n")
  assert.throws(() => sdk.openConfiguredPortalInvoiceDocuments('relative.cjs', 'indexed'), /authority/i)
  assert.throws(() => sdk.openConfiguredPortalInvoiceDocuments(authority, 'disclosed'), /portal.*authority/i)
})

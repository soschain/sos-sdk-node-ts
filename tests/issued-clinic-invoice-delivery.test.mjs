// Flow contract: the billing authority binds an authenticated collection to the selected patient and the approved recipient index. Send only the exact PDF and UBL. Return delivery only after the clinic's proof is registered for those originals.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import * as sdk from '../dist/index.js'

const contentId = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const pdf = Buffer.from('%PDF-1.4\nClinical invoice\n%%EOF\n')
const ubl = Buffer.from('<Invoice>Clinical invoice</Invoice>')
const manifestVersion = contentId(Buffer.from('clinic invoice manifest'))
const collection = {resourceType: 'Bundle', type: 'collection', entry: []}
const selection = {
  invoiceIdentifier: 'clinic-invoice-1',
  issuerReference: 'Organization/clinic',
  recipientReference: 'RelatedPerson/representative',
  subjectReference: 'Patient/insured-animal',
  recipientIndexReference: 'did:web:example.test:recipient',
  pdfIdentifier: 'invoice-pdf',
  ublIdentifier: 'invoice-ubl',
}

test('delivers exact originals only to the currently approved index and requires the registered clinic proof', async () => {
  const {pdfIdentifier, ublIdentifier, recipientIndexReference, ...scope} = selection
  let condition = 'ready'
  let deliveries = 0
  const dependencies = {
    readIssuedInvoiceCollection(binding, source) {
      assert.deepEqual(binding, {...scope, pdfIdentifier, ublIdentifier})
      assert.deepEqual(source, collection)
      if (condition === 'other-patient') throw new TypeError('The issued invoice does not match the expected subject')
      return {pdf, ubl: condition === 'missing' ? new Uint8Array() : ubl}
    },
    async resolveDelivery(expected) {
      assert.deepEqual(expected, {...scope, recipientIndexReference})
      const approved = {...expected}
      if (condition === 'wrong-index') approved.recipientIndexReference = 'did:web:example.test:another-user'
      if (condition === 'wrong-clinic') approved.issuerReference = 'Organization/another-clinic'
      return {
        ...approved,
        async send({binding, readOriginals}) {
          deliveries++
          assert.deepEqual(binding, {
            invoiceReference: selection.invoiceIdentifier, pdfContentId: contentId(pdf), ublContentId: contentId(ubl),
          })
          const originals = await readOriginals()
          assert.deepEqual(originals, {pdf, ubl})
          originals.pdf.fill(0)
          assert.deepEqual(await readOriginals(), {pdf, ubl})
          return {proof: {status: condition === 'unsigned' ? 'pending' : 'registered', manifestVersion}}
        },
      }
    },
  }
  const dispatch = (selected = selection) => sdk.dispatchIssuedClinicInvoice(selected, collection, dependencies)
  assert.deepEqual(await dispatch(), {proof: {status: 'registered', manifestVersion}})
  assert.equal(deliveries, 1)
  for (const [mode, error] of [['wrong-index', /unauthorized/], ['wrong-clinic', /unauthorized/],
    ['other-patient', /expected subject/], ['missing', /originals/]]) {
    condition = mode
    await assert.rejects(dispatch(), error)
  }
  await assert.rejects(dispatch({...selection, subjectReference: ''}), /binding/i)
  assert.equal(deliveries, 1)
  condition = 'unsigned'
  await assert.rejects(dispatch(), /proof/i)
  assert.equal(deliveries, 2)
})
